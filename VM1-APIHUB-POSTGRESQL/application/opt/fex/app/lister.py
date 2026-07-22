"""
app/lister.py

Client for the privileged setuid lister (docker/nfs-lister) + the path helpers
that map explorer coordinates to the real filesystem paths it serves.

The lister serves listings/reads/writes/tar/du AS the accessing user, so the
KERNEL enforces POSIX ACLs — this app never bypasses or overrides them
(DOC-211 HLD Amt-02). Every call carries `X-User` (the signed-in username) and
the shared `X-Lister-Secret`; the lister resolves username -> uid/gid via NSS.
"""
import os
import httpx

from app.config import (
    NFS_MOUNTS, LISTER_MOUNTS, NFS_LISTER_URL, LISTER_SECRET, NFS_ENABLED,
    LUSTRE_LISTER_ROOT,
)
from app.logging_conf import log
import app.catalog as catalog


# ── path helpers ────────────────────────────────────────────────────────────
def _nfs_under_mounts(rp: str) -> bool:
    """Under an NFS mount (gates uploads)."""
    rp = os.path.normpath(rp)
    return any(rp == m or rp.startswith(m + os.sep) for m in NFS_MOUNTS)


def _lister_under_mounts(rp: str) -> bool:
    """Under ANY lister-served mount (NFS or Lustre) — gates reads/lists/tar/du."""
    rp = os.path.normpath(rp)
    return any(rp == m or rp.startswith(m + os.sep) for m in LISTER_MOUNTS)


def _lustre_real_path(vol: str, rel: str) -> str:
    """Real path for a Lustre browse coordinate (volume + rel). Dev collapses
    every volume onto LUSTRE_LISTER_ROOT; prod uses /<volume>/<rel>."""
    rel = (rel or "").strip("/")
    if LUSTRE_LISTER_ROOT:
        return LUSTRE_LISTER_ROOT + ("/" + rel if rel else "")
    return "/" + vol + ("/" + rel if rel else "")


def _to_lister_path(path: str) -> str:
    """Normalize a file_path to the real path the lister serves. Already-real
    paths pass through; a StarFish Lustre coordinate `/<volume>/<rel>` is
    remapped onto LUSTRE_LISTER_ROOT (dev)."""
    p = os.path.normpath(path or "")
    if _lister_under_mounts(p):
        return p
    if LUSTRE_LISTER_ROOT:
        seg = p.strip("/").split("/", 1)
        if seg and seg[0] in {r["vol"] for r in catalog.volume_roots()}:
            rel = seg[1] if len(seg) > 1 else ""
            return LUSTRE_LISTER_ROOT + ("/" + rel if rel else "")
    return p


def _tier(path: str) -> str:
    """nfs|lustre label for logs."""
    p = os.path.normpath(path or "")
    return "nfs" if any(p == m or p.startswith(m + os.sep) for m in NFS_MOUNTS) else "lustre"


def _headers(username: str) -> dict:
    return {"X-User": username, "X-Lister-Secret": LISTER_SECRET}


# ── lister calls ────────────────────────────────────────────────────────────
async def nfs_list(username: str, path: str):
    """Directory listing AS the user. Returns (entries, error)."""
    if not NFS_ENABLED:
        return [], "listing not configured"
    try:
        async with httpx.AsyncClient(timeout=15.0) as c:
            r = await c.get(NFS_LISTER_URL + "/list", params={"path": path},
                            headers=_headers(username))
    except Exception as e:                       # lister down -> surface, don't 500
        log.warning("lister_unreachable", error=str(e))
        return [], "lister unreachable"
    if r.status_code == 200:
        return r.json().get("entries", []), None
    try:
        return [], r.json().get("error", f"http {r.status_code}")
    except Exception:
        return [], f"http {r.status_code}"


async def nfs_write(username: str, path: str, data: bytes):
    """Write a file AS the user (kernel enforces write ACL). Returns (ok, error)."""
    if not NFS_ENABLED:
        return False, "listing not configured"
    try:
        async with httpx.AsyncClient(timeout=60.0) as c:
            r = await c.request("PUT", NFS_LISTER_URL + "/write", params={"path": path},
                                content=data, headers=_headers(username))
    except Exception as e:
        log.warning("lister_unreachable", error=str(e))
        return False, "lister unreachable"
    if r.status_code == 200:
        return True, None
    try:
        return False, r.json().get("error", f"http {r.status_code}")
    except Exception:
        return False, f"http {r.status_code}"
