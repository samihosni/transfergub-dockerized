import json

import os

import re

import secrets

from datetime import timedelta



from fastapi import APIRouter, Request, Depends, HTTPException, Form

from fastapi.responses import JSONResponse



from app import db

from app import audit

from app.config import DATAMOVER_BASE, GROUP_ROLE_MAP

from app.logging_conf import log

from app.utils import now_utc, file_path_hash

from app.auth.session import require_role, verify_csrf, require_session
from app.auth.roles import group_name
from app.lister import (_to_lister_path, _lister_under_mounts, _nfs_under_mounts,
                        _lister_volume_root, txhub_create, txhub_reap)



router = APIRouter()


def _parse_users(s: str) -> list[str]:
    """Split a free-text recipient field into bare, lowercased usernames."""
    return sorted({u.split("@")[0].strip().lower()
                   for u in re.split(r"[\s,;]+", s or "") if u.strip()})


def _parse_groups(s: str) -> list[str]:
    """Split a free-text group field into normalized IdP group names (bare CN)."""
    return sorted({group_name(g) for g in re.split(r"[\s,;]+", s or "") if g.strip()})



# ---------------------------------------------------------------------------

# LINKS

# ---------------------------------------------------------------------------





@router.post("/action/link/new")

async def create_link(



    request: Request,



    file_path:  str = Form(...),



    link_type:  str = Form(...),



    ttl_h:      int = Form(...),



    recipient:        str = Form(""),   # legacy: a single-user BEARER link

    recipient_users:  str = Form(""),   # authenticated: allowed usernames

    recipient_groups: str = Form(""),   # authenticated: allowed IdP groups

    txhub:            bool = Form(False),  # deliver via a hardlink share (see _txhub below)



    csrf_token: str = Form(...),



    user: dict = Depends(require_role(["VCC_USER", "ZA_USER"])),



):



    if not verify_csrf(request, csrf_token):



        raise HTTPException(status_code=403, detail="CSRF check failed")

    # Who may use this link. Two shapes:
    #   BEARER (1 user, no groups): served setuid AS that user via the datamover
    #     /dl token — a copyable URL, no login. (Legacy `recipient` maps here.)
    #   AUTHENTICATED (any group, or >1 user): an allow-list; the recipient opens
    #     it from their portal (login), we check membership, and serve the file
    #     setuid AS THE CALLER — their own ACL (Amt-02: we enforce, never grant).
    raw       = recipient_users if (recipient_users or "").strip() else recipient
    users_raw = [u.strip() for u in re.split(r"[\s,;]+", raw or "") if u.strip()]
    users  = _parse_users(raw)               # bare, deduped — used to MATCH the caller
    groups = _parse_groups(recipient_groups)
    if not users and not groups:
        raise HTTPException(status_code=400, detail="At least one recipient user or group is required")

    authenticated = bool(groups) or len(users) > 1

    if link_type not in ("https", "webdav", "https-zip", "https-tar"):



        raise HTTPException(status_code=400, detail="Invalid link_type")

    # v1: multi-recipient / group links are direct HTTPS download only. WebDAV and
    # archive links stay single-user bearer for now (per-request portal auth TBD).
    if authenticated and link_type != "https":
        raise HTTPException(status_code=400,
            detail="Group / multi-recipient links support only direct HTTPS download for now")



    if not (1 <= ttl_h <= 168):



        raise HTTPException(status_code=400, detail="TTL must be 1-168 hours")







    base_url     = DATAMOVER_BASE
    dm_token     = secrets.token_urlsafe(48)
    expires_at   = now_utc() + timedelta(hours=ttl_h)
    role         = "VCC_USER" if "VCC_USER" in user["roles"] else "ZA_USER"
    stored_path  = file_path

    # ── txhub: deliver via a per-share hardlink share ───────────────────────
    # The lister (as root) hardlinks the source into <vol>/txhub_shares/<id>/ and grants the
    # recipients traverse+read on that dir. We then store the SHARE path as file_path,
    # so all serving (verify-link, /dl, /dav, link_download) works unchanged. The hardlink
    # shares the source inode → the kernel still enforces the file's OWN ACL on read (Amt-02).
    txhub_backed_val  = False
    share_dir_val = None
    share_slug_val = None
    share_vol_val = None
    if txhub:
        real = _to_lister_path(file_path)
        if not _lister_under_mounts(real):
            raise HTTPException(status_code=400, detail="File is not available for a txhub link")
        if _nfs_under_mounts(real):
            raise HTTPException(status_code=400, detail="txhub shares are Lustre-only in this version")
        share_vol_val = _lister_volume_root(real)
        owner = (user["user_id"].split("@", 1)[0] or "")
        res, err = await txhub_create(share_vol_val, [real], users, groups, owner=owner)
        if err or not res:
            code = 502 if (err or "").startswith("lister unreachable") else 400
            raise HTTPException(status_code=code, detail=f"Could not create the share: {err or 'unknown error'}")
        share_dir_val  = res["share_dir"]
        share_slug_val = res["share_id"]
        txhub_backed_val   = True
        entries = res.get("entries") or []
        if link_type == "https":
            if not entries:
                await txhub_reap(share_dir_val)
                raise HTTPException(status_code=400,
                    detail="Recipients cannot read the source file — it can't be shared "
                           "(a hardlink would grant access they lack; Amt-02).")
            stored_path = os.path.join(share_dir_val, entries[0]["rel"])  # abs path of the single hardlink
        else:
            stored_path = share_dir_val          # /dav or /dl-archive serve the share dir

    if authenticated:
        # No copyable URL — recipients find it in their portal ("Shared with me")
        # and download setuid as themselves. `recipient` (the single-user bearer
        # column) is unset; the allow-list lives in recipient_users / _groups.
        single_recipient = None
        ins_users, ins_groups = users, groups
        download_url     = None
    else:
        # Bearer: keep the recipient EXACTLY as entered (UPN preserved for display /
        # verify-link); the allow-list arrays stay empty so it never surfaces as a
        # portal "shared with me" link.
        single_recipient = (users_raw[0] if users_raw else users[0]).lower()
        ins_users, ins_groups = [], []
        if link_type == "webdav":
            download_url = f"{base_url}/dav/{dm_token}"
        elif link_type == "https-tar":
            download_url = f"{base_url}/dl-archive/{dm_token}?fmt=tar"
        elif link_type == "https-zip":
            download_url = f"{base_url}/dl-archive/{dm_token}?fmt=zip"
        else:
            download_url = f"{base_url}/dl/{dm_token}"

    try:
        async with db.pg_pool.acquire() as conn, conn.transaction():
            share_id_val = None
            if txhub_backed_val:
                # Quick-share = an EPHEMERAL first-class share, reaped by the sweep when its
                # last link dies (see main.py _txhub_reaper). Keeps today's one-click UX.
                share_id_val = await conn.fetchval(
                    """INSERT INTO txhub_shares
                         (slug, name, share_dir, volume, created_by, created_by_role,
                          recipient_users, recipient_groups, ephemeral)
                       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,true) RETURNING id""",
                    share_slug_val, f"Quick share: {os.path.basename(file_path) or file_path}",
                    share_dir_val, share_vol_val, user["user_id"], role, users, groups)
            link_id = await conn.fetchval(
                """
                INSERT INTO links
                  (link_type, created_by, created_by_role, recipient,
                   recipient_users, recipient_groups, file_path,
                   file_path_hash, expires_at, dm_token,
                   txhub_backed, share_dir, share_id)
                VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
                RETURNING id
                """,
                link_type, user["user_id"], role, single_recipient,
                ins_users, ins_groups, stored_path, file_path_hash(stored_path),
                expires_at, dm_token,
                txhub_backed_val, share_dir_val, share_id_val,
            )

            await audit.record(
                "link.create", category=audit.ADMIN, target=file_path,
                target_type="link", target_id=link_id,
                detail={"link_type": link_type, "ttl_h": ttl_h, "authenticated": authenticated,
                        "recipient": single_recipient,
                        "recipient_users": ins_users, "recipient_groups": ins_groups,
                        "txhub": txhub_backed_val, "share_dir": share_dir_val},
                conn=conn, **audit.ctx(request, user),
            )
    except Exception:
        # Don't orphan a share no link row references (the reaper would never find it).
        if share_dir_val:
            try: await txhub_reap(share_dir_val)
            except Exception: pass
        raise







    log.info("link_created", link_id=str(link_id), user=user["user_id"], file=file_path,
             authenticated=authenticated)

    return {
        "status":        "success",
        "link":          download_url,          # null for authenticated (portal-discovered)
        "link_id":       str(link_id),
        "link_type":     link_type,
        "authenticated": authenticated,
        "recipients":    {"users": users, "groups": groups},
        "expires_at":    expires_at.isoformat(),
    }





@router.get("/api/link-recipients")
async def link_recipients(request: Request, user: dict = Depends(require_role(["VCC_USER", "ZA_USER"]))):
    """Typeahead sources for the Create-Link recipient pickers. No directory lookup —
    just the known platform groups plus the users/groups THIS creator has shared with
    before (from their own link history). Suggestions only; free entry still allowed."""
    rows = await db.pg_pool.fetch(
        "SELECT recipient, recipient_users, recipient_groups FROM links WHERE created_by = $1",
        user["user_id"])
    users, groups = set(), set(GROUP_ROLE_MAP.keys())
    for r in rows:
        if r["recipient"]:
            users.add(r["recipient"].split("@")[0].strip().lower())
        for u in (r["recipient_users"] or []):
            users.add(u)
        for g in (r["recipient_groups"] or []):
            groups.add(g)
    return {"users": sorted(u for u in users if u), "groups": sorted(g for g in groups if g)}


@router.get("/api/shared-links")
async def shared_links(request: Request, user: dict = Depends(require_session)):
    """Authenticated links shared with the caller — directly (recipient_users) or
    via one of their IdP groups (recipient_groups). Membership is read from the
    caller's OWN session (never trusted from the client). Each is downloaded
    setuid as the caller via /action/link/download."""
    uname  = (user.get("user_id", "").split("@", 1)[0] or "").lower()
    groups = [g for g in (user.get("groups") or [])]
    rows = await db.pg_pool.fetch(
        """
        SELECT l.dm_token, l.link_type, l.file_path, l.created_by, l.created_at, l.expires_at,
               l.recipient_groups, l.share_id, n.name AS ns_name, n.slug AS ns_slug,
               n.webdav_auth_mode, n.webdav_pw_scope, n.https_auth_mode, n.https_pw_scope,
               n.access_mode, n.sftp_auth_mode, n.volume, n.share_dir
        FROM links l LEFT JOIN txhub_shares n ON n.id = l.share_id
        WHERE l.status = 'active' AND l.expires_at > now()
          AND ( $1 = ANY(l.recipient_users) OR l.recipient_groups && $2::text[] )
          AND (l.share_id IS NULL OR n.status = 'active')
        ORDER BY l.created_at DESC
        LIMIT 200
        """,
        uname, groups,
    )
    def _via(rg):
        hit = sorted(set(rg or []) & set(groups))
        return ("group:" + hit[0]) if hit else "direct"
    return {
        "links": [{
            "token":        r["dm_token"],
            "is_share": r["share_id"] is not None,
            "share_id": r["share_id"],
            "webdav_auth_mode": r["webdav_auth_mode"],
            "webdav_pw_scope": r["webdav_pw_scope"],
            "https_auth_mode": r["https_auth_mode"],
            "https_pw_scope": r["https_pw_scope"],
            "access_mode": r["access_mode"],
            "sftp_auth_mode": r["sftp_auth_mode"] or "off",
            "slug": r["ns_slug"],
            # Where the share lives, so recipients see its Lustre volume + path (share only).
            "volume":       (r["volume"] or "").lstrip("/") if r["share_id"] is not None else None,
            "location":     r["share_dir"] if r["share_id"] is not None else None,
            # A share is a browsable collection (show its name); a plain link is one file.
            "file":         r["ns_name"] if r["share_id"] is not None
                            else ((r["file_path"] or "").rstrip("/").split("/")[-1] or r["file_path"]),
            "file_path":    r["file_path"],
            "link_type":    r["link_type"],
            "shared_by":    r["created_by"],
            "via":          _via(r["recipient_groups"]),
            "created_at":   r["created_at"].isoformat() if r["created_at"] else None,
            "expires_at":   r["expires_at"].isoformat() if r["expires_at"] else None,
        } for r in rows],
    }


@router.post("/action/link/batch")

async def create_batch_link(

    request: Request,

    file_paths: list[str] = Form(...),

    link_type:  str = Form(...),

    ttl_h:      int = Form(...),

    recipient:  str = Form(""),

    csrf_token: str = Form(...),

    user: dict = Depends(require_role(["VCC_USER", "ZA_USER"])),

):

    if not verify_csrf(request, csrf_token):

        raise HTTPException(status_code=403, detail="CSRF check failed")

    # Served setuid AS the recipient — required (see create_link).
    recipient = (recipient or "").strip().lower()

    if not recipient:

        raise HTTPException(status_code=400, detail="recipient is required")

    if link_type not in ("https-zip", "https-tar"):

        raise HTTPException(status_code=400, detail="Batch links must be https-zip or https-tar")

    if not (1 <= ttl_h <= 168):

        raise HTTPException(status_code=400, detail="TTL must be 1-168 hours")



    # de-dupe / sanity-check the selection

    file_paths = list(dict.fromkeys(p for p in file_paths if p))

    if len(file_paths) < 2:

        raise HTTPException(status_code=400, detail="Select at least 2 items for a batch link")

    if len(file_paths) > 100:

        raise HTTPException(status_code=400, detail="Too many items selected (max 100)")



    base_url     = DATAMOVER_BASE

    dm_token     = secrets.token_urlsafe(48)

    expires_at   = now_utc() + timedelta(hours=ttl_h)

    role         = "VCC_USER" if "VCC_USER" in user["roles"] else "ZA_USER"



    # Reuse the file_path TEXT column: prefix + JSON list, so a single link

    # row can represent many source paths without touching the schema.

    stored_path  = "BATCH:" + json.dumps(file_paths)

    fmt          = "zip" if link_type == "https-zip" else "tar"

    download_url = f"{base_url}/dl-archive/{dm_token}?fmt={fmt}"



    async with db.pg_pool.acquire() as conn, conn.transaction():

        link_id = await conn.fetchval(
            """
            INSERT INTO links
              (link_type, created_by, created_by_role, recipient, file_path,
               file_path_hash, expires_at, dm_token)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
            RETURNING id
            """,
            link_type, user["user_id"], role, recipient,
            stored_path, file_path_hash(stored_path),
            expires_at, dm_token,
        )

        await audit.record(
            "link.create", category=audit.ADMIN, target_type="link", target_id=link_id,
            detail={"link_type": link_type, "count": len(file_paths), "ttl_h": ttl_h,
                    "batch": True, "recipient": recipient},
            conn=conn, **audit.ctx(request, user),
        )



    log.info("batch_link_created", link_id=str(link_id), user=user["user_id"], count=len(file_paths))

    return {

        "status":     "success",

        "link":       download_url,

        "link_id":    str(link_id),

        "link_type":  link_type,

        "expires_at": expires_at.isoformat(),

    }





# ---------------------------------------------------------------------------



# LINKS - update TTL (VCC/ZA only, must own the link)



# ---------------------------------------------------------------------------





@router.post("/action/link/ttl")



async def update_link_ttl(



    request: Request,



    link_id:    int = Form(...),



    ttl_h:      int = Form(...),



    csrf_token: str = Form(...),



    user: dict = Depends(require_role(["VCC_USER", "ZA_USER"])),



):



    if not verify_csrf(request, csrf_token):



        raise HTTPException(status_code=403, detail="CSRF check failed")

    if not (1 <= ttl_h <= 720):



        raise HTTPException(status_code=400, detail="TTL must be 1-720 hours")







    async with db.pg_pool.acquire() as conn, conn.transaction():



        row = await conn.fetchrow(



            "SELECT created_by, status FROM links WHERE id=$1", link_id



        )



        if not row:



            raise HTTPException(status_code=404, detail="Link not found")



        if row["created_by"] != user["user_id"]:



            raise HTTPException(status_code=403, detail="Not your link")



        if row["status"] != "active":



            raise HTTPException(status_code=409, detail="Link is not active")







        new_expires = now_utc() + timedelta(hours=ttl_h)



        await conn.execute(



            "UPDATE links SET expires_at=$1 WHERE id=$2",



            new_expires, link_id



        )

        await audit.record(
            "link.ttl", category=audit.ADMIN, target_type="link", target_id=link_id,
            detail={"new_ttl_h": ttl_h}, conn=conn, **audit.ctx(request, user),
        )



    log.info("link_ttl_updated", link_id=link_id, user=user["user_id"], new_ttl_h=ttl_h)

    return JSONResponse({"status": "updated", "expires_at": new_expires.isoformat()})





@router.post("/action/link/revoke")



async def revoke_link(



    request: Request,



    link_id:    int = Form(...),



    csrf_token: str = Form(...),



    user: dict = Depends(require_role(["VCC_USER", "ZA_USER"])),



):



    if not verify_csrf(request, csrf_token):



        raise HTTPException(status_code=403, detail="CSRF check failed")







    async with db.pg_pool.acquire() as conn, conn.transaction():



        row = await conn.fetchrow(



            "SELECT dm_token, created_by, status, txhub_backed, share_dir, share_reaped_at, "
            "share_id FROM links WHERE id=$1", link_id,



        )



        if not row:



            raise HTTPException(status_code=404, detail="Link not found")



        if row["created_by"] != user["user_id"]:



            raise HTTPException(status_code=403, detail="Not your link")



        if row["status"] != "active":



            raise HTTPException(status_code=409, detail="Link already revoked or expired")







        await conn.execute(



            "UPDATE links SET status='revoked', revoked_at=$1, revoked_by=$2 WHERE id=$3",



            now_utc(), user["user_id"], link_id,



        )

        await audit.record(
            "link.revoke", category=audit.ADMIN, target_type="link", target_id=link_id,
            conn=conn, **audit.ctx(request, user),
        )

    # Share lifecycle is DECOUPLED from link-revoke (a first-class share outlives any one
    # link). Only an EPHEMERAL quick-share is reaped here, and only when this was its last active
    # link. First-class shares are reaped by delete/expiry (the sweep). Reap outside the txn.
    if row["share_id"] is not None:
        ns = await db.pg_pool.fetchrow(
            "SELECT ephemeral, share_dir, reaped_at FROM txhub_shares WHERE id=$1",
            row["share_id"])
        if ns and ns["ephemeral"] and not ns["reaped_at"]:
            others = await db.pg_pool.fetchval(
                "SELECT count(*) FROM links WHERE share_id=$1 AND status='active'", row["share_id"])
            if others == 0:
                ok, err = await txhub_reap(ns["share_dir"])
                if ok:
                    await db.pg_pool.execute(
                        "UPDATE txhub_shares SET reaped_at=now(), status='deleted' WHERE id=$1", row["share_id"])
                    await db.pg_pool.execute(
                        "UPDATE links SET share_reaped_at=now() WHERE share_id=$1", row["share_id"])
                else:
                    log.warning("txhub_reap_failed", link_id=link_id, error=err)   # sweep will retry
    elif row["txhub_backed"] and row["share_dir"] and not row["share_reaped_at"]:
        # Legacy per-link share (pre-migration, no share_id) — reap inline as before.
        ok, err = await txhub_reap(row["share_dir"])
        if ok:
            await db.pg_pool.execute(
                "UPDATE links SET share_reaped_at=$1 WHERE id=$2", now_utc(), link_id)
        else:
            log.warning("txhub_reap_failed", link_id=link_id, error=err)

    log.info("link_revoked", link_id=link_id, user=user["user_id"])

    return JSONResponse({"status": "revoked"})





@router.get("/api/links")



async def list_links(



    request: Request,



    user: dict = Depends(require_role(["VCC_USER", "ZA_USER"])),



):



    async with db.pg_pool.acquire() as conn:



        rows = await conn.fetch(



            """



            SELECT id, link_type, recipient, file_path, created_at, expires_at, status,



                   usage_count, revoked_at, dm_token



            FROM links



            WHERE created_by=$1



            ORDER BY created_at DESC



            LIMIT 100



            """,



            user["user_id"],



        )



    links = [dict(r) for r in rows]



    for lnk in links:



        lnk["id"]         = str(lnk["id"])



        lnk["created_at"] = lnk["created_at"].isoformat() if lnk["created_at"] else None



        lnk["expires_at"] = lnk["expires_at"].isoformat() if lnk["expires_at"] else None



        lnk["revoked_at"] = lnk["revoked_at"].isoformat() if lnk["revoked_at"] else None



        # Build the absolute download URL server-side, using the same

        # DATAMOVER_BASE the link was originally created with -- so the

        # frontend never has to guess/reconstruct it from its own origin

        # (which is wrong: the dashboard's origin is the frontend nginx,

        # not the datamover).

        if lnk["status"] == "active" and lnk["dm_token"]:

            if lnk["link_type"] == "webdav":

                lnk["download_url"] = f"{DATAMOVER_BASE}/dav/{lnk['dm_token']}/"

            elif lnk["link_type"] in ("https-tar", "https-zip"):

                fmt = "zip" if lnk["link_type"] == "https-zip" else "tar"

                lnk["download_url"] = f"{DATAMOVER_BASE}/dl-archive/{lnk['dm_token']}?fmt={fmt}"

            else:

                lnk["download_url"] = f"{DATAMOVER_BASE}/dl/{lnk['dm_token']}"

        else:

            lnk["download_url"] = None



    return JSONResponse({"links": links})
