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
from fastapi import APIRouter, Request, Depends, Form, File, UploadFile, HTTPException
from fastapi.responses import JSONResponse, StreamingResponse

from app.logging_conf import log
from app import audit
from app.auth.session import require_session, require_role, verify_csrf
from app.config import (
    NFS_MOUNTS, NFS_HOME_MOUNT, NFS_ENABLED, NFS_LISTER_URL, LISTER_SECRET,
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


def _entry_rows(abs_path: str, vol: str, rel_path: str, entries: list) -> list:
    base = abs_path.rstrip("/")
    rows = []
    for e in entries:
        rows.append({
            "file_path": f"{base}/{e['name']}",
            "name":      e["name"],
            "type":      "directory" if e.get("type") == "directory" else "file",
            "vol":       vol,
            "rel_path":  (rel_path + "/" + e["name"]) if rel_path else e["name"],
            "size":      e.get("size"),
            "mtime":     _fmt_mtime(e.get("mtime")),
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
            # 3P Lustre browse: ACL-enforced via the lister (not the advisory index).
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

    return JSONResponse({
        "user":                 user["user_id"],
        "roles":                roles,
        "files":                files,
        "can_generate_links":   not is_3p,
        "can_approve_requests": "VCC_USER" in roles,
        "can_upload":           "VCC_USER" in roles or "ZA_USER" in roles,
        "can_view_audit":       "VCC_USER" in roles,
    })


# ── ACL-enforced storage actions (all served AS the signed-in user) ──────────
def _lister_stream(uname: str, endpoint: str, p: str):
    client = httpx.AsyncClient(timeout=None)
    req = client.build_request("GET", NFS_LISTER_URL + endpoint, params={"path": p},
                               headers={"X-User": uname, "X-Lister-Secret": LISTER_SECRET})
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
            r = await c.get(NFS_LISTER_URL + "/du", params={"path": p},
                            headers={"X-User": _uname(user), "X-Lister-Secret": LISTER_SECRET})
    except Exception as e:
        log.warning("lister_unreachable", error=str(e))
        raise HTTPException(status_code=502, detail="Size unavailable")
    if r.status_code != 200:
        raise HTTPException(status_code=r.status_code, detail="Size unavailable")
    return JSONResponse(r.json())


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
    data = await file.read()
    ok, err = await nfs_write(_uname(user), f"{base}/{safe}", data)
    if ok:
        await audit.record("file.upload", category=audit.TRANSFER, target=f"{base}/{safe}",
                           target_type="file", detail={"bytes": len(data), "name": safe},
                           **audit.ctx(request, user))
        log.info("nfs_upload", user=_uname(user), path=f"{base}/{safe}", bytes=len(data))
        return JSONResponse({"status": "success", "name": safe, "bytes": len(data)})
    return JSONResponse({"status": "error", "error": err},
                        status_code=(403 if err == "permission denied" else 400))
