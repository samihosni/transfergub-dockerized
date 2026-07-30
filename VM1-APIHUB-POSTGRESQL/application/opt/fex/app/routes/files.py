"""
app/routes/files.py

The mount-rooted file explorer + its ACL-enforced storage actions.

Listing: no `vol` -> roots (Lustre volumes via StarFish + NFS Home/Shared);
`nfs:` vol -> setuid lister browse; Lustre + 3P -> setuid lister browse
(kernel-enforced); Lustre + internal -> StarFish native browse (advisory).

Downloads/uploads all stream through the setuid lister AS the signed-in user —
the kernel enforces their POSIX ACLs and we never override them (DOC-211 HLD
Amt-02). The lister resolves username -> uid/gid via NSS, so we send the bare
username (user_id is a UPN `<user>@<domain>`; strip the domain for X-User).
"""
import os
import re
import time

import httpx
from fastapi import APIRouter, Request, Depends, Form, File, UploadFile, HTTPException, Query
from fastapi.responses import JSONResponse, StreamingResponse

from app.logging_conf import log
from app import audit
from app import db
from app.auth.session import require_session, require_role, verify_csrf
from app.config import (
    NFS_MOUNTS, NFS_HOME_MOUNT, NFS_ENABLED, STORAGE_BROKER_URL, BROKER_SECRET,
    SHARE_REQUESTS_ENABLED, APP_PASSWORDS_ENABLED, INCOMING_QUOTA_DEFAULT_BYTES, MAX_UPLOAD_BYTES,
)
import app.catalog as catalog
from app.lister import (
    nfs_list, nfs_write, _nfs_under_mounts, _lister_under_mounts,
    _to_lister_path, _lustre_real_path,
)

router = APIRouter()


def _uname(user: dict) -> str:
    """Bare username for the lister's NSS lookup (user_id is `<user>@<domain>`)."""
    return (user.get("user_id", "").split("@", 1)[0]) or ""


def _fmt_mtime(mt) -> str | None:
    if mt is None:
        return None
    if isinstance(mt, (int, float)):
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(mt))
    return str(mt)


# TransferHUB's own scaffolding lives at each volume root: `txhub_shares` (the hardlink share
# tree) and `txhub_quarantine` (upload staging, root:root 0700). Neither is user data, so both are
# hidden from the explorer/picker — the quarantine one especially, since surfacing it as a pickable
# source would contradict the "you only see what you can read" guarantee (§8/§9).
_HIDDEN_SYSTEM_DIRS = {"txhub_shares", "txhub_quarantine"}


def _entry_rows(abs_path: str, vol: str, rel_path: str, entries: list) -> list:
    base = abs_path.rstrip("/")
    rows = []
    for e in entries:
        if e.get("name") in _HIDDEN_SYSTEM_DIRS:  # hide TransferHUB's scaffolding from the explorer
            continue
        rows.append({
            "file_path": f"{base}/{e['name']}",
            "name":      e["name"],
            "type":      "directory" if e.get("type") == "directory" else "file",
            "vol":       vol,
            "rel_path":  (rel_path + "/" + e["name"]) if rel_path else e["name"],
            "size":      e.get("size"),
            "mtime":     _fmt_mtime(e.get("mtime")),
            "mode":      e.get("mode"),   # POSIX mode (S_IMODE int) for the explorer's permissions column
            "readable":  e.get("readable"),  # kernel's own read verdict for the caller (mode+ACL+traversal)
        })
    return rows


# ── explorer listing ────────────────────────────────────────────────────────
@router.get("/api/files")
async def list_files(request: Request, user: dict = Depends(require_session)):
    roles = user.get("roles", [])
    is_3p = "3P_USER" in roles
    uname = _uname(user)
    vol      = (request.query_params.get("vol") or "").strip()
    rel_path = (request.query_params.get("path") or "").strip().strip("/")

    try:
        if vol.startswith("nfs:"):
            # NFS browse via the setuid lister — lists AS the user, kernel-enforced.
            mount    = vol[len("nfs:"):]
            abs_path = mount if not rel_path else mount.rstrip("/") + "/" + rel_path
            files = []
            if _nfs_under_mounts(os.path.normpath(abs_path)):
                entries, err = await nfs_list(uname, abs_path)
                if err:
                    log.info("nfs_browse", user=uname, path=abs_path, error=err)
                files = _entry_rows(abs_path, vol, rel_path, entries)

        elif vol and is_3p and NFS_ENABLED:
            # 3P Lustre browse: ACL-enforced via the setuid lister (kernel-enforced;
            # the 3P sees only what their pre-existing POSIX ACL allows). Never the
            # advisory index — and we never grant access, only enforce it.
            abs_path = _lustre_real_path(vol, rel_path)
            entries, err = await nfs_list(uname, abs_path)
            if err:
                log.info("lustre_browse_3p", user=uname, path=abs_path, error=err)
            files = _entry_rows(abs_path, vol, rel_path, entries)

        elif vol:
            # Internal Lustre browse: the fast StarFish advisory index.
            if catalog.enabled():
                children = await catalog.browse(vol, rel_path)
                files = [{"file_path": c["path"], "name": c["name"], "type": c["type"],
                          "vol": c["vol"], "rel_path": c["rel_path"],
                          "size": c.get("size"), "mtime": c.get("mtime")}
                         for c in children]
            else:
                files = []

        elif is_3p:
            # 3P root: the browsable storage volumes + the NFS shares (Home/Shared),
            # to find files to REQUEST. Browsing is setuid-enforced — the 3P only ever
            # sees entries their pre-existing POSIX ACL allows.
            files = [{"file_path": r["path"], "name": r["name"], "type": "directory",
                      "tier": "lustre", "vol": r["vol"], "rel_path": r["subpath"],
                      "browsable": True} for r in catalog.volume_roots()] if catalog.enabled() else []
            for m in NFS_MOUNTS:
                mp = m.rstrip("/")
                if NFS_HOME_MOUNT and os.path.realpath(mp) == os.path.realpath(NFS_HOME_MOUNT):
                    files.append({"file_path": f"{mp}/{uname}", "name": "Home",
                                  "type": "directory", "tier": "nfs", "vol": f"nfs:{mp}",
                                  "rel_path": uname, "browsable": NFS_ENABLED,
                                  "pending": not NFS_ENABLED, "home": True})
                else:
                    files.append({"file_path": mp, "name": (os.path.basename(mp) or mp).capitalize(),
                                  "type": "directory", "tier": "nfs", "vol": f"nfs:{mp}",
                                  "rel_path": "", "browsable": NFS_ENABLED,
                                  "pending": not NFS_ENABLED})

        else:
            # Root: Lustre volumes (StarFish) + the NFS tiers (Home/Shared).
            files = [{"file_path": r["path"], "name": r["name"], "type": "directory",
                      "tier": "lustre", "vol": r["vol"], "rel_path": r["subpath"],
                      "browsable": True} for r in catalog.volume_roots()] if catalog.enabled() else []
            for m in NFS_MOUNTS:
                mp = m.rstrip("/")
                if NFS_HOME_MOUNT and os.path.realpath(mp) == os.path.realpath(NFS_HOME_MOUNT):
                    files.append({"file_path": f"{mp}/{uname}", "name": "Home",
                                  "type": "directory", "tier": "nfs", "vol": f"nfs:{mp}",
                                  "rel_path": uname, "browsable": NFS_ENABLED,
                                  "pending": not NFS_ENABLED, "home": True})
                else:
                    files.append({"file_path": mp, "name": (os.path.basename(mp) or mp).capitalize(),
                                  "type": "directory", "tier": "nfs", "vol": f"nfs:{mp}",
                                  "rel_path": "", "browsable": NFS_ENABLED,
                                  "pending": not NFS_ENABLED})
    except Exception as e:
        log.error("list_files_error", error=str(e), user=uname)
        return JSONResponse({"error": "Internal server error"}, status_code=500)

    # Belt-and-suspenders: never surface TransferHUB's scaffolding dirs, whichever branch
    # produced the list (the catalog/advisory path doesn't go through _entry_rows).
    files = [f for f in files if f.get("name") not in _HIDDEN_SYSTEM_DIRS]

    return JSONResponse({
        "user":                 user["user_id"],
        "roles":                roles,
        "files":                files,
        "can_generate_links":   not is_3p,
        "can_approve_requests": "VCC_USER" in roles,
        "can_upload":           "VCC_USER" in roles or "ZA_USER" in roles,
        "can_view_audit":       "VCC_USER" in roles,
        "can_manage_orgs":      "VCC_USER" in roles,
        "share_requests_enabled": SHARE_REQUESTS_ENABLED,
        "app_passwords_enabled": APP_PASSWORDS_ENABLED,
        "incoming_quota_default_bytes": INCOMING_QUOTA_DEFAULT_BYTES,
    })


# ── ACL-enforced storage actions (all served AS the signed-in user) ──────────
def _lister_stream(uname: str, endpoint: str, p: str):
    client = httpx.AsyncClient(timeout=None)
    req = client.build_request("GET", STORAGE_BROKER_URL + endpoint, params={"path": p},
                               headers={"X-User": uname, "X-Broker-Secret": BROKER_SECRET})
    return client, req


# Formats the recipient may pick; the lister may still DOWNGRADE the level to "store" for a huge
# selection (surfaced as X-Archive-Compression), but never changes the container the user asked for
# except tar-family -> plain .tar when stored (a .tar.gz that isn't gzipped would be a broken file).
_ARCHIVE_FORMATS = {"zip", "tar", "tar.gz", "tar.bz2", "tar.xz", "tar.zst"}


def _archive_ext(fmt: str, tier: str) -> str:
    if fmt == "zip":
        return "zip"
    return "tar" if tier == "store" else fmt          # stored tar family serves uncompressed


def _lister_archive_req(uname: str, base: str, rels: list, fmt: str):
    """Build a streaming request to the lister's /archive: base `path` + repeated `item` (relative
    to base; empty list = the whole base) + `fmt`. httpx encodes the list of tuples as repeats."""
    client = httpx.AsyncClient(timeout=None)
    params = [("path", base), ("fmt", fmt)] + [("item", r) for r in rels if r]
    req = client.build_request("GET", STORAGE_BROKER_URL + "/archive", params=params,
                               headers={"X-User": uname, "X-Broker-Secret": BROKER_SECRET})
    return client, req


@router.get("/action/download")
async def direct_download(request: Request, path: str, user: dict = Depends(require_session)):
    if "3P_USER" in user.get("roles", []):
        raise HTTPException(status_code=403, detail="External users must request a download link for approval")
    p = _to_lister_path(path)
    if not (NFS_ENABLED and _lister_under_mounts(p)):
        raise HTTPException(status_code=400, detail="Direct download is not available for this file")
    fname = os.path.basename(p) or "download"
    client, req = _lister_stream(_uname(user), "/read", p)
    resp = await client.send(req, stream=True)
    if resp.status_code != 200:
        await resp.aclose(); await client.aclose()
        raise HTTPException(status_code=(403 if resp.status_code == 403 else 404), detail="File is not accessible")

    try:  # fail-closed: record the transfer before a single byte streams
        await audit.record("file.download", category=audit.TRANSFER, target=p,
                           target_type="file", detail={"path": p}, **audit.ctx(request, user))
    except Exception:
        await resp.aclose(); await client.aclose()
        raise

    async def _gen():
        try:
            async for chunk in resp.aiter_bytes():
                yield chunk
        finally:
            await resp.aclose(); await client.aclose()

    return StreamingResponse(_gen(), media_type="application/octet-stream",
                             headers={"Content-Disposition": f'attachment; filename="{fname}"'})


@router.get("/action/link/download")
async def link_download(request: Request, token: str, user: dict = Depends(require_session)):
    """Download a file shared via an AUTHENTICATED link (user/group allow-list).
    The caller must be a named recipient or a member of a recipient group; the file
    is then streamed setuid AS THE CALLER, so the kernel enforces the caller's OWN
    pre-existing ACL — membership never grants access they lack (Amt-02)."""
    row = await db.pg_pool.fetchrow(
        "SELECT file_path, recipient_users, recipient_groups "
        "FROM links WHERE dm_token = $1 AND status = 'active' AND expires_at > now()",
        token)
    if not row:
        raise HTTPException(status_code=403, detail="Link not available or expired")
    r_users  = {u.lower() for u in (row["recipient_users"] or [])}
    r_groups = set(row["recipient_groups"] or [])
    if not r_users and not r_groups:
        # A single-user bearer link — served by the datamover /dl token, not here.
        raise HTTPException(status_code=400, detail="This link uses a direct download URL")
    uname = _uname(user)
    if uname.lower() not in r_users and not (set(user.get("groups") or []) & r_groups):
        raise HTTPException(status_code=403, detail="This link is not shared with you")

    real = _to_lister_path(row["file_path"])
    if not _lister_under_mounts(real):
        raise HTTPException(status_code=400, detail="File is not available")
    fname = os.path.basename(real) or "download"
    # Kernel authorization: serve SETUID as the caller — an ACL denial is a clean 403.
    client, req = _lister_stream(uname, "/read", real)
    resp = await client.send(req, stream=True)
    if resp.status_code != 200:
        await resp.aclose(); await client.aclose()
        raise HTTPException(status_code=(403 if resp.status_code == 403 else 404), detail="File is not accessible")
    try:
        await audit.record("file.download", category=audit.TRANSFER, target=real,
                           target_type="file", detail={"path": row["file_path"], "via": "shared-link"},
                           **audit.ctx(request, user))
    except Exception:
        await resp.aclose(); await client.aclose(); raise

    async def _gen():
        try:
            async for chunk in resp.aiter_bytes():
                yield chunk
        finally:
            await resp.aclose(); await client.aclose()

    return StreamingResponse(_gen(), media_type="application/octet-stream",
                             headers={"Content-Disposition": f'attachment; filename="{fname}"'})


# ── recipient-facing share browse + download (authenticated; setuid AS THE CALLER) ──
async def _share_from_token(token: str, user: dict) -> str:
    """Resolve a share token -> the real share_dir, after checking the share is
    active/unexpired and the caller is a recipient. 404 if unknown/expired, 403 if not a recipient."""
    row = await db.pg_pool.fetchrow(
        "SELECT l.recipient_users, l.recipient_groups, n.share_dir "
        "FROM links l JOIN txhub_shares n ON n.id = l.share_id "
        "WHERE l.dm_token=$1 AND l.status='active' AND l.expires_at > now() AND n.status='active'", token)
    if not row:
        raise HTTPException(status_code=404, detail="Share not available or expired")
    uname = _uname(user)
    r_users  = {u.lower() for u in (row["recipient_users"] or [])}
    r_groups = set(row["recipient_groups"] or [])
    if uname.lower() not in r_users and not (set(user.get("groups") or []) & r_groups):
        raise HTTPException(status_code=403, detail="This share is not shared with you")
    return row["share_dir"]


def _share_confine(base: str, path: str):
    """realpath-confine `path` under the share `base`. Returns the real target or None (escape)."""
    target = os.path.realpath(os.path.join(base, (path or "").lstrip("/")))
    if (target == base or target.startswith(base + os.sep)) and _lister_under_mounts(target):
        return target
    return None


@router.get("/api/share/{token}/list")
async def share_browse(token: str, request: Request, path: str = "",
                           user: dict = Depends(require_session)):
    base   = await _share_from_token(token, user)
    target = _share_confine(base, path)
    if not target:
        raise HTTPException(status_code=403, detail="Path outside the share")
    entries, err = await nfs_list(_uname(user), target)          # setuid as the caller
    rel = os.path.relpath(target, base)
    rel = "" if rel == "." else rel
    rows = [{"name": e["name"], "type": e.get("type"), "size": e.get("size"),
             "mtime": e.get("mtime"),
             "rel_path": (rel + "/" + e["name"]) if rel else e["name"]}
            for e in (entries or [])]
    return {"path": rel, "files": rows}


def _share_stream(request: Request, user: dict, target: str, endpoint: str, media: str, fname: str, event: str):
    """Stream a share file (/read) or folder archive (/tar) setuid as the caller."""
    async def _run():
        client, req = _lister_stream(_uname(user), endpoint, target)
        resp = await client.send(req, stream=True)
        if resp.status_code != 200:
            await resp.aclose(); await client.aclose()
            raise HTTPException(status_code=(403 if resp.status_code == 403 else 404), detail="Not accessible")
        try:
            await audit.record(event, category=audit.TRANSFER, target=target, target_type="file",
                               detail={"via": "share"}, **audit.ctx(request, user))
        except Exception:
            await resp.aclose(); await client.aclose(); raise
        async def _gen():
            try:
                async for chunk in resp.aiter_bytes():
                    yield chunk
            finally:
                await resp.aclose(); await client.aclose()
        return StreamingResponse(_gen(), media_type=media,
                                 headers={"Content-Disposition": f'attachment; filename="{fname}"'})
    return _run()


@router.get("/action/share/{token}/download")
async def share_download(token: str, request: Request, path: str,
                             user: dict = Depends(require_session)):
    base   = await _share_from_token(token, user)
    target = _share_confine(base, path)
    if not target:
        raise HTTPException(status_code=403, detail="Path outside the share")
    fname = os.path.basename(target) or "download"
    return await _share_stream(request, user, target, "/read", "application/octet-stream", fname, "file.download")


@router.get("/action/share/{token}/archive")
async def share_archive(token: str, request: Request,
                            item: list[str] = Query(default=[]), fmt: str = "zip",
                            path: str = "", user: dict = Depends(require_session)):
    """Stream ONE archive over a multi-selection of files+folders in the share. `item=` may
    repeat (relative paths); `path=` is the single-folder fallback; neither = the whole share.
    `fmt` picks the container (zip default); the lister adapts the compression level to the total
    size and reports it back via X-Archive-Compression."""
    base = await _share_from_token(token, user)
    if fmt not in _ARCHIVE_FORMATS:
        fmt = "zip"
    raw = [i for i in item if i] or ([path] if path else [])
    rels = []
    for it in raw:
        target = _share_confine(base, it)                # realpath-confine each selection under the ns
        if not target:
            raise HTTPException(status_code=403, detail="Path outside the share")
        r = os.path.relpath(target, base)
        rels.append("" if r == "." else r)

    uname = _uname(user)
    client, req = _lister_archive_req(uname, base, rels, fmt)
    resp = await client.send(req, stream=True)
    if resp.status_code != 200:
        await resp.aclose(); await client.aclose()
        raise HTTPException(status_code=(403 if resp.status_code == 403 else 404), detail="Not accessible")
    tier  = resp.headers.get("X-Archive-Compression", "")
    ctype = resp.headers.get("Content-Type", "application/octet-stream")
    ext   = _archive_ext(fmt, tier)
    if len([r for r in rels if r]) == 1:
        stem = os.path.basename([r for r in rels if r][0]) or "download"
    else:
        stem = (await db.pg_pool.fetchval(
            "SELECT n.name FROM txhub_shares n JOIN links l ON l.share_id=n.id "
            "WHERE l.dm_token=$1", token)) or "share"
    stem  = re.sub(r"[^A-Za-z0-9._ -]", "_", stem).strip() or "download"
    fname = f"{stem}.{ext}"

    try:
        await audit.record("file.download_archive", category=audit.TRANSFER, target=base,
                           target_type="file",
                           detail={"via": "share", "fmt": fmt, "tier": tier, "items": rels},
                           **audit.ctx(request, user))
    except Exception:
        await resp.aclose(); await client.aclose(); raise

    async def _gen():
        try:
            async for chunk in resp.aiter_bytes():
                yield chunk
        finally:
            await resp.aclose(); await client.aclose()

    headers = {"Content-Disposition": f'attachment; filename="{fname}"'}
    if tier:
        headers["X-Archive-Compression"] = tier
    return StreamingResponse(_gen(), media_type=ctype, headers=headers)


@router.get("/action/download-archive")
async def download_archive(request: Request, path: str, user: dict = Depends(require_session)):
    if "3P_USER" in user.get("roles", []):
        raise HTTPException(status_code=403, detail="External users must request a download link")
    p = _to_lister_path(path)
    if not (NFS_ENABLED and _lister_under_mounts(p)):
        raise HTTPException(status_code=400, detail="Archive download is not available for this path")
    name = os.path.basename(p) or "archive"
    client, req = _lister_stream(_uname(user), "/tar", p)
    resp = await client.send(req, stream=True)
    if resp.status_code != 200:
        await resp.aclose(); await client.aclose()
        raise HTTPException(status_code=(403 if resp.status_code == 403 else 404), detail="Folder is not accessible")

    try:  # fail-closed: record the transfer before streaming the archive
        await audit.record("file.download_archive", category=audit.TRANSFER, target=p,
                           target_type="file", detail={"path": p}, **audit.ctx(request, user))
    except Exception:
        await resp.aclose(); await client.aclose()
        raise

    async def _gen():
        try:
            async for chunk in resp.aiter_bytes():
                yield chunk
        finally:
            await resp.aclose(); await client.aclose()

    return StreamingResponse(_gen(), media_type="application/gzip",
                             headers={"Content-Disposition": f'attachment; filename="{name}.tar.gz"'})


@router.get("/action/folder-size")
async def folder_size(request: Request, path: str, user: dict = Depends(require_session)):
    p = _to_lister_path(path)
    if not (NFS_ENABLED and _lister_under_mounts(p)):
        raise HTTPException(status_code=400, detail="Size is not available for this path")
    try:
        async with httpx.AsyncClient(timeout=30.0) as c:
            r = await c.get(STORAGE_BROKER_URL + "/du", params={"path": p},
                            headers={"X-User": _uname(user), "X-Broker-Secret": BROKER_SECRET})
    except Exception as e:
        log.warning("lister_unreachable", error=str(e))
        raise HTTPException(status_code=502, detail="Size unavailable")
    if r.status_code != 200:
        raise HTTPException(status_code=r.status_code, detail="Size unavailable")
    return JSONResponse(r.json())


@router.get("/api/share/{token}/my-uploads")
async def share_my_uploads(token: str, request: Request, user: dict = Depends(require_session)):
    """A recipient's own uploads to this share (scanning/pending/approved/rejected/infected),
    recipient-gated by the same token->share->recipient check as browsing the share."""
    row = await db.pg_pool.fetchrow(
        "SELECT l.recipient_users, l.recipient_groups, n.id AS share_id "
        "FROM links l JOIN txhub_shares n ON n.id = l.share_id "
        "WHERE l.dm_token=$1 AND l.status='active' AND l.expires_at > now() AND n.status='active'", token)
    if not row:
        raise HTTPException(status_code=404, detail="Share not available or expired")
    uname = _uname(user)
    r_users  = {u.lower() for u in (row["recipient_users"] or [])}
    r_groups = set(row["recipient_groups"] or [])
    if uname.lower() not in r_users and not (set(user.get("groups") or []) & r_groups):
        raise HTTPException(status_code=403, detail="This share is not shared with you")
    rows = await db.pg_pool.fetch(
        "SELECT id, filename, dest_rel_path, status, scan_result, channel, created_at, review_comment "
        "FROM txhub_uploads WHERE share_id=$1 AND lower(uploaded_by)=lower($2) "
        "ORDER BY created_at DESC LIMIT 100", row["share_id"], uname)
    return JSONResponse({"uploads": [{
        "id": r["id"], "filename": r["filename"], "path": r["dest_rel_path"],
        "status": r["status"], "scan_result": r["scan_result"], "channel": r["channel"],
        "created_at": r["created_at"].isoformat() if r["created_at"] else None,
        "comment": r["review_comment"],
    } for r in rows]})


@router.post("/action/upload/nfs")
async def upload_nfs(
    request: Request,
    dir_path:   str = Form(...),
    csrf_token: str = Form(...),
    file: UploadFile = File(...),
    user: dict = Depends(require_role(["VCC_USER", "ZA_USER"])),
):
    if not verify_csrf(request, csrf_token):
        raise HTTPException(status_code=403, detail="CSRF check failed")
    if not NFS_ENABLED:
        raise HTTPException(status_code=503, detail="Uploads are not configured")
    safe = os.path.basename((file.filename or "").strip()).replace("\x00", "")
    safe = re.sub(r"[^A-Za-z0-9._ -]", "_", safe).lstrip(".") or "upload.bin"
    base = os.path.normpath(dir_path.rstrip("/"))
    if not _nfs_under_mounts(base):
        raise HTTPException(status_code=403, detail="Target is outside the NFS mounts")
    # Measure the spooled upload, reject oversize early, and stream it to the setuid broker in chunks —
    # never buffer the whole body in this worker (Finding 1).
    sf = file.file
    sf.seek(0, os.SEEK_END); size = sf.tell(); sf.seek(0)
    if size <= 0:
        raise HTTPException(status_code=400, detail="Empty file")
    if MAX_UPLOAD_BYTES and size > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail=f"Upload exceeds the {MAX_UPLOAD_BYTES}-byte limit")
    async def _nfs_stream():
        while True:
            chunk = await file.read(262144)
            if not chunk:
                break
            yield chunk
    ok, err = await nfs_write(_uname(user), f"{base}/{safe}", _nfs_stream(), size)
    if ok:
        await audit.record("file.upload", category=audit.TRANSFER, target=f"{base}/{safe}",
                           target_type="file", detail={"bytes": size, "name": safe},
                           **audit.ctx(request, user))
        log.info("nfs_upload", user=_uname(user), path=f"{base}/{safe}", bytes=size)
        return JSONResponse({"status": "success", "name": safe, "bytes": size})
    return JSONResponse({"status": "error", "error": err},
                        status_code=(403 if err == "permission denied" else 400))
