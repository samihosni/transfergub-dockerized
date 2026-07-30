from fastapi import APIRouter, Request, Response, HTTPException



from app import db

from app import audit

from app import webdav_pw

from app.logging_conf import log

from app.utils import now_utc

from app.config import BROKER_SECRET

from app.lister import _to_lister_path, lister_principals

import hmac



router = APIRouter()



# ---------------------------------------------------------------------------

# Datamover Verification (NGINX auth_request for downloads)

# ---------------------------------------------------------------------------





@router.get("/internal/verify-link")



async def verify_link(request: Request, token: str):



    log.info("verify_link_request", client=request.client.host)



    if not token:



        raise HTTPException(status_code=401, detail="Missing token")







    try:



        async with db.pg_pool.acquire(timeout=5.0) as conn:



            row = await conn.fetchrow(



                "SELECT l.file_path, l.recipient, l.status, l.expires_at "
                "FROM links l "
                "WHERE l.dm_token=$1",



                token



            )



            if not row:



                raise HTTPException(status_code=401, detail="Invalid token")



            if row["status"] != "active":



                raise HTTPException(status_code=403, detail="Token revoked or inactive")



            if now_utc() > row["expires_at"]:



                await conn.execute("UPDATE links SET status='expired' WHERE dm_token=$1", token)



                raise HTTPException(status_code=403, detail="Token expired")

            async with conn.transaction():
                await conn.execute("UPDATE links SET usage_count = usage_count + 1 WHERE dm_token=$1", token)
                await audit.record(
                    "link.download", category=audit.TRANSFER,
                    actor=None, actor_roles=[], source="system",
                    ip=audit.client_ip(request), target=row["file_path"],
                    target_type="link", detail={"path": row["file_path"]}, conn=conn,
                )

            # The download is served setuid AS the recipient (kernel enforces
            # the recipient's pre-existing POSIX ACL — Amt-02: we enforce, never
            # grant). Relay the bare username + lister secret so the datamover
            # can forward them to the setuid lister. Both are internal-only
            # (captured by nginx auth_request_set, never sent to the client).
            recipient = row["recipient"] or ""
            x_user = recipient.split("@")[0] if recipient else ""

            # The datamover proxies the download to the lister as ?path=<X-File-Path>,
            # so the header must already be a lister-mount path. Translate the stored
            # coordinate (a StarFish volume path like /fz21/... or an already-real
            # /mnt|/home|/shared path) into the share the lister serves.
            lister_path = _to_lister_path(row["file_path"])

            log.info("verify_link_success", path=row["file_path"],
                     lister_path=lister_path, recipient=recipient)

            return Response(



                content="OK",



                status_code=200,



                headers={
                    "X-File-Path": lister_path,
                    "X-User": x_user,
                    "X-Broker-Secret": BROKER_SECRET,
                },



            )



    except HTTPException:



        raise

    except Exception as e:



        log.error("verify_link_error", error=str(e))



        raise


# ---------------------------------------------------------------------------
# WebDAV authorization (called by the SSSD webdav-auth sidecar)
# ---------------------------------------------------------------------------
@router.get("/internal/verify-share-webdav")
async def verify_share_webdav(request: Request, token: str, channel: str = "webdav", stage: str = "authz"):
    """Two-stage door for a WebDAV/HTTPS mount, so the sidecar can AUTHENTICATE BEFORE it authorizes
    (Finding 2 — previously recipiency + the share.authorize audit ran before any password check, which
    let an unauthenticated probe enumerate directory users/recipiency and forge audit rows):
      stage='mode'  -> return ONLY the channel's auth mode for `token` (no recipiency check, NO audit),
                       so the sidecar knows whether to verify the directory password (PAM) or an
                       app-password. Reachable pre-auth, but reveals only share config, never recipiency.
      stage='authz' -> the full recipiency check + audit + lister coordinates, called by the sidecar
                       ONLY after the credential authenticated. So the non-recipient 403 is now reachable
                       only WITH valid credentials (the caller authenticated as themselves), and the
                       share.authorize record is written only post-authentication.

    The webdav-auth sidecar calls this. Our job is authorization only: is this directory user —
    or one of their directory groups — a recipient of the link behind `token`?

    Identity is trusted from the sidecar over the isolated internal network
    (X-Webdav-User / X-Webdav-Groups from NSS/SSSD), NEVER from the WebDAV client.
    Works for both share-backed links (recipient_users/groups) and single-file
    bearer links (recipient). Returns the setuid-lister coordinates + the share's
    auth mode (X-Webdav-Auth-Mode) on success; 403 for a non-recipient, 404 for an
    unknown/inactive/expired link.

    This is AUTHORIZATION only — it does not check the password. The sidecar then
    verifies credentials per the returned mode ('sssd' -> PAM; 'app_password' ->
    /internal/verify-webdav-apppw). Identity is always the directory user, so the
    lister still serves setuid AS them regardless of how they authenticate.
    """
    user   = (request.headers.get("X-Webdav-User") or "").strip()
    groups = {g for g in (request.headers.get("X-Webdav-Groups") or "").split(",") if g}
    if not token or not user:
        raise HTTPException(status_code=400, detail="Missing token or user")
    uname = user.split("@", 1)[0].lower()

    try:
        async with db.pg_pool.acquire(timeout=5.0) as conn:
            row = await conn.fetchrow(
                """SELECT l.status, l.expires_at, l.recipient,
                          l.recipient_users, l.recipient_groups,
                          l.file_path, l.share_id,
                          n.share_dir, n.status AS share_status,
                          n.webdav_auth_mode, n.https_auth_mode
                     FROM links l
                     LEFT JOIN txhub_shares n ON n.id = l.share_id
                    WHERE l.dm_token = $1""",
                token,
            )
            if not row:
                raise HTTPException(status_code=404, detail="Unknown link")
            if row["status"] != "active":
                raise HTTPException(status_code=404, detail="Link inactive")
            if row["share_id"] is not None and row["share_status"] != "active":
                raise HTTPException(status_code=404, detail="Share inactive")
            if now_utc() > row["expires_at"]:
                await conn.execute("UPDATE links SET status='expired' WHERE dm_token=$1", token)
                raise HTTPException(status_code=404, detail="Link expired")

            # Pick the auth mode for the requested channel FIRST — the sidecar peeks this (stage='mode')
            # to learn HOW to authenticate. Bearer (single-file) links are always directory-password. A
            # share carries a mode per channel; direct HTTPS defaults to 'off' (portal-only) until enabled.
            # channel-off is share config (not a per-user secret), so it may 403 even at the mode stage.
            channel = channel if channel in ("webdav", "https") else "webdav"
            if row["share_id"] is None:
                mode = "sssd"
            elif channel == "https":
                mode = row["https_auth_mode"] or "off"
                if mode == "off":
                    raise HTTPException(status_code=403,
                                        detail="Direct HTTPS download is disabled for this share")
            else:
                mode = row["webdav_auth_mode"] or "sssd"
                if mode == "off":
                    raise HTTPException(status_code=403,
                                        detail="WebDAV is disabled for this share")

            # stage='mode': the sidecar only needs the mode to pick pam vs app-password. No recipiency
            # check and NO audit here — those wait until the credential has actually authenticated.
            if stage == "mode":
                return Response(content="OK", status_code=200,
                                headers={"X-Share-Auth-Mode": mode})

            # stage='authz' (only after the sidecar authenticated the credential): recipiency + audit.
            # Recipient set: named users + a legacy single recipient, plus groups.
            r_users = {u.lower() for u in (row["recipient_users"] or [])}
            if row["recipient"]:
                r_users.add(row["recipient"].split("@", 1)[0].lower())
            r_groups = set(row["recipient_groups"] or [])
            if uname not in r_users and not (groups & r_groups):
                raise HTTPException(status_code=403, detail="Not a recipient")

            # A share serves its dir; a bearer link serves its file_path.
            served = row["share_dir"] if row["share_id"] is not None else row["file_path"]
            await audit.record(
                "share.authorize", category=audit.TRANSFER,
                actor=uname, actor_roles=[], source=channel,
                ip=audit.client_ip(request), target=served,
                target_type="share" if row["share_id"] is not None else "link",
                detail={"via": channel, "mode": mode, "token_share": row["share_id"] is not None},
                conn=conn,
            )
            log.info("verify_share_webdav_ok", user=uname, share_id=row["share_id"],
                     channel=channel, mode=mode)
            return Response(
                content="OK", status_code=200,
                headers={
                    "X-File-Path":       _to_lister_path(served),
                    "X-User":            uname,
                    "X-Broker-Secret":   BROKER_SECRET,
                    "X-Share-Auth-Mode": mode,
                },
            )
    except HTTPException:
        raise
    except Exception as e:
        log.error("verify_share_webdav_error", error=str(e))
        raise


@router.post("/internal/verify-webdav-apppw")
async def verify_webdav_apppw(request: Request):
    """Verify a WebDAV APP-PASSWORD (share mode='app_password'). The sidecar calls
    this only after /verify-share-webdav returned mode=app_password, so recipiency
    is already established; here we check the presented secret against the stored
    hash — 'shared' (one per share) or 'per_recipient'. 200 on match, 401 otherwise.
    The credential is never the directory password, so it never reaches the AD/LDAP."""
    body     = await request.json()
    token    = (body.get("token") or "").strip()
    uname    = (body.get("user") or "").split("@", 1)[0].strip().lower()
    password = body.get("password") or ""
    channel  = body.get("channel") if body.get("channel") in ("webdav", "https") else "webdav"
    if not token or not uname or not password:
        raise HTTPException(status_code=400, detail="Missing token/user/password")

    async with db.pg_pool.acquire(timeout=5.0) as conn:
        row = await conn.fetchrow(
            """SELECT n.id AS share_id, n.status,
                      n.webdav_auth_mode, n.webdav_pw_scope,
                      n.https_auth_mode,  n.https_pw_scope,
                      n.webdav_pw_hash
                 FROM links l JOIN txhub_shares n ON n.id = l.share_id
                WHERE l.dm_token = $1 AND l.status = 'active' AND l.expires_at > now()""",
            token,
        )
        if not row or row["status"] != "active":
            raise HTTPException(status_code=404, detail="Unknown or inactive share")
        # The scope for THIS channel decides which stored secret to check (the
        # secret store itself is shared across channels).
        mode  = (row["https_auth_mode"] if channel == "https" else row["webdav_auth_mode"]) or "off"
        scope = row["https_pw_scope"]  if channel == "https" else row["webdav_pw_scope"]
        if mode != "app_password":
            raise HTTPException(status_code=400, detail="Channel does not use app-password auth")

        ok = False
        if scope == "shared":
            ok = webdav_pw.verify(password, row["webdav_pw_hash"] or "")
        elif scope == "per_recipient":
            prow = await conn.fetchrow(
                "SELECT pw_hash, revoked_at FROM txhub_webdav_passwords "
                "WHERE share_id = $1 AND username = $2",
                row["share_id"], uname,
            )
            if prow and prow["revoked_at"] is None and webdav_pw.verify(password, prow["pw_hash"]):
                ok = True
                await conn.execute(
                    "UPDATE txhub_webdav_passwords SET last_used_at = now() "
                    "WHERE share_id = $1 AND username = $2",
                    row["share_id"], uname,
                )

        await audit.record(
            "share.auth", category=audit.TRANSFER,
            actor=uname, actor_roles=[], source=channel,
            outcome="success" if ok else "fail",
            target=str(row["share_id"]), target_type="share",
            detail={"mode": "app_password", "scope": scope, "channel": channel},
            conn=conn,
        )
        if not ok:
            raise HTTPException(status_code=401, detail="Invalid app-password")
        return Response(content="OK", status_code=200)


@router.get("/internal/sftp-map")
async def sftp_map(request: Request):
    """Recipiency map the sftp-gateway's reconciler uses to build each recipient's per-user 'My Shares'
    landing. For every ACTIVE, PUBLISHED, sftp-enabled share, expand recipient_groups -> member
    usernames (the same NSS resolution the setuid serve uses) and emit {username: [{name, slug,
    share_dir}]}. Broker-secret gated (the reconciler is a node-local service, not internet-facing);
    the endpoint is also only reachable on the internal network via apihub-nginx."""
    # Fail CLOSED if the secret is unset — otherwise compare_digest("", "") is True and an empty header
    # would authorize (Finding 4). The broker enforces the same guard; the deploy also refuses to start
    # with an empty secret (compose ${...:?}), so this is defense-in-depth.
    if not BROKER_SECRET or not hmac.compare_digest(request.headers.get("X-Broker-Secret", ""), BROKER_SECRET):
        raise HTTPException(status_code=403, detail="forbidden")
    rows = await db.pg_pool.fetch(
        """SELECT n.id, n.slug, n.name, n.share_dir, n.recipient_users, n.recipient_groups
             FROM txhub_shares n
            WHERE n.status='active' AND n.sftp_auth_mode='sssd'
              AND EXISTS (SELECT 1 FROM links l
                            WHERE l.share_id=n.id AND l.status='active' AND l.expires_at > now())""")
    # Resolve group -> member usernames once (directory NSS via the lister, same source as recipiency).
    data, _err = await lister_principals()
    gmembers = {g["name"]: {(m or "").lower() for m in (g.get("members") or [])}
                for g in ((data or {}).get("groups") or [])}
    out: dict = {}
    for r in rows:
        recips = {u.lower() for u in (r["recipient_users"] or [])}
        for grp in (r["recipient_groups"] or []):
            recips |= gmembers.get(grp, set())
        entry = {"name": r["name"], "slug": r["slug"], "share_dir": r["share_dir"]}
        for u in recips:
            out.setdefault(u, []).append(entry)
    return {"users": out}
