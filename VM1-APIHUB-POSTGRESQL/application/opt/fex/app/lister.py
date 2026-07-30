"""
app/lister.py

Client for the privileged setuid lister (docker/storage-broker) + the path helpers
that map explorer coordinates to the real filesystem paths it serves.

The lister serves listings/reads/writes/tar/du AS the accessing user, so the
KERNEL enforces POSIX ACLs — this app never bypasses or overrides them
(DOC-211 HLD Amt-02). Every call carries `X-User` (the signed-in username) and
the shared `X-Broker-Secret`; the lister resolves username -> uid/gid via NSS.
"""
import os
import httpx

from app.config import (
    NFS_MOUNTS, LISTER_MOUNTS, STORAGE_BROKER_URL, BROKER_SECRET, NFS_ENABLED,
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
    return {"X-User": username, "X-Broker-Secret": BROKER_SECRET}


# ── lister calls ────────────────────────────────────────────────────────────
async def nfs_list(username: str, path: str):
    """Directory listing AS the user. Returns (entries, error)."""
    if not NFS_ENABLED:
        return [], "listing not configured"
    try:
        async with httpx.AsyncClient(timeout=15.0) as c:
            r = await c.get(STORAGE_BROKER_URL + "/list", params={"path": path},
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


async def nfs_write(username: str, path: str, stream, size: int):
    """Write a file AS the user (kernel enforces write ACL), STREAMING the body so it is never buffered
    whole in memory (Finding 1). `stream` is an async iterator of chunks; `size` is forwarded as the
    Content-Length. Returns (ok, error)."""
    if not NFS_ENABLED:
        return False, "listing not configured"
    try:
        async with httpx.AsyncClient(timeout=600.0) as c:
            r = await c.request("PUT", STORAGE_BROKER_URL + "/write", params={"path": path},
                                content=stream,
                                headers={**_headers(username), "Content-Length": str(int(size))})
    except Exception as e:
        log.warning("lister_unreachable", error=str(e))
        return False, "lister unreachable"
    if r.status_code == 200:
        return True, None
    try:
        return False, r.json().get("error", f"http {r.status_code}")
    except Exception:
        return False, f"http {r.status_code}"


# ── txhub share management (root ops on the lister; secret-gated, no X-User) ──
def _secret_headers() -> dict:
    return {"X-Broker-Secret": BROKER_SECRET}


def _lister_volume_root(real: str):
    """The lister-mount root (Lustre volume) that contains `real`, or None. A share lives at
    <root>/txhub_shares and can only hold hardlinks from files on that same root (same filesystem)."""
    rp = os.path.normpath(real or "")
    for m in LISTER_MOUNTS:
        if rp == m or rp.startswith(m + os.sep):
            return m
    return None


async def txhub_create(volume: str, sources: list, users: list, groups: list, owner: str = None,
                       slug: str = None):
    """Create a hardlink share under <volume>/txhub_shares (lister, as root). `slug` is a readable dir
    name (from the share name; caller guarantees uniqueness). `sources` may be empty (an empty share).
    `owner` (the creating VCC) is granted browse (r-x) on the dir but is not a recipient/pre-checked.
    Returns (result, error); result = {share_id, share_dir, entries, skipped}. Amt-02: hardlinks share
    the source inode; the lister ACL-pre-checks each."""
    try:
        async with httpx.AsyncClient(timeout=120.0) as c:
            r = await c.post(STORAGE_BROKER_URL + "/txhub/share",
                             json={"volume": volume, "sources": sources, "users": users,
                                   "groups": groups, "owner": owner, "slug": slug},
                             headers=_secret_headers())
    except Exception as e:
        log.warning("lister_unreachable", error=str(e))
        return None, "lister unreachable"
    if r.status_code == 200:
        return r.json(), None
    try:
        return None, r.json().get("error", f"http {r.status_code}")
    except Exception:
        return None, f"http {r.status_code}"


async def txhub_add(share_dir: str, sources: list, users: list, groups: list, owner: str = None,
                    flatten: bool = False, force: bool = False):
    """Hardlink more sources into an existing share (lister ACL-pre-checks each). `flatten` drops a
    folder's files at the share top instead of a same-named subdir. `force` is the audited override:
    link even files the recipients can't read (granted access) — added items come back `granted:true`.
    Returns (result, error); result = {added:[{rel,src,granted}], skipped:[{rel,src,reason}]}."""
    try:
        async with httpx.AsyncClient(timeout=120.0) as c:
            r = await c.post(STORAGE_BROKER_URL + "/txhub/add",
                             json={"share_dir": share_dir, "sources": sources, "users": users,
                                   "groups": groups, "owner": owner, "flatten": flatten, "force": force},
                             headers=_secret_headers())
    except Exception as e:
        log.warning("lister_unreachable", error=str(e))
        return None, "lister unreachable"
    if r.status_code == 200:
        return r.json(), None
    try:
        return None, r.json().get("error", f"http {r.status_code}")
    except Exception:
        return None, f"http {r.status_code}"


async def txhub_reap(share_dir: str):
    """Reap a share (unlink hardlinks + rmdir scaffolding). Idempotent. Returns (ok, error)."""
    try:
        async with httpx.AsyncClient(timeout=60.0) as c:
            r = await c.post(STORAGE_BROKER_URL + "/txhub/reap",
                             json={"share_dir": share_dir},
                             headers=_secret_headers())
    except Exception as e:
        log.warning("lister_unreachable", error=str(e))
        return False, "lister unreachable"
    if r.status_code == 200:
        return True, None
    try:
        return False, r.json().get("error", f"http {r.status_code}")
    except Exception:
        return False, f"http {r.status_code}"


async def lister_principals():
    """Enumerate the directory (SSSD/NSS, via the lister — the SSSD-joined box) for the recipient
    pickers: real users + groups. Returns (data, error) where data = {users:[{name,uid}],
    groups:[{name,gid}]}. Metadata only, no user data — the apihub route gates it to VCC/ZA."""
    try:
        async with httpx.AsyncClient(timeout=10.0) as c:
            r = await c.get(STORAGE_BROKER_URL + "/principals", headers=_secret_headers())
    except Exception as e:
        log.warning("lister_unreachable", error=str(e))
        return None, "lister unreachable"
    if r.status_code == 200:
        return r.json(), None
    return None, f"http {r.status_code}"


async def txhub_precheck(sources: list, users: list, groups: list, flatten: bool = False):
    """DRY-RUN the add ACL pre-check (no FS changes): which candidate source FILES the recipients can
    read. Returns (data, error); data = {total, readable:[src], unreadable:[{src,rel,blocked_for}]}."""
    try:
        async with httpx.AsyncClient(timeout=60.0) as c:
            r = await c.post(STORAGE_BROKER_URL + "/txhub/precheck",
                             json={"sources": sources, "users": users, "groups": groups, "flatten": flatten},
                             headers=_secret_headers())
    except Exception as e:
        log.warning("lister_unreachable", error=str(e))
        return None, "lister unreachable"
    if r.status_code == 200:
        return r.json(), None
    try:
        return None, r.json().get("error", f"http {r.status_code}")
    except Exception:
        return None, f"http {r.status_code}"


async def txhub_remove(share_dir: str, rels: list):
    """Unlink specific entries from a share (source inodes survive). Returns (data, error);
    data = {removed:[rel]}."""
    try:
        async with httpx.AsyncClient(timeout=60.0) as c:
            r = await c.post(STORAGE_BROKER_URL + "/txhub/remove",
                             json={"share_dir": share_dir, "rels": rels}, headers=_secret_headers())
    except Exception as e:
        log.warning("lister_unreachable", error=str(e))
        return None, "lister unreachable"
    if r.status_code == 200:
        return r.json(), None
    try:
        return None, r.json().get("error", f"http {r.status_code}")
    except Exception:
        return None, f"http {r.status_code}"


async def txhub_setacl(share_dir: str, users: list, groups: list, owner: str = None,
                       remove_users: list = None, remove_groups: list = None):
    """Recompute a share's recipient ACL on its DIRECTORIES only (never the hardlinked files — Amt-02):
    setfacl -x the departed principals, then -m the current set. Returns (ok, error)."""
    try:
        async with httpx.AsyncClient(timeout=60.0) as c:
            r = await c.post(STORAGE_BROKER_URL + "/txhub/setacl",
                             json={"share_dir": share_dir, "users": users, "groups": groups, "owner": owner,
                                   "remove_users": remove_users or [], "remove_groups": remove_groups or []},
                             headers=_secret_headers())
    except Exception as e:
        log.warning("lister_unreachable", error=str(e))
        return False, "lister unreachable"
    if r.status_code == 200:
        return True, None
    try:
        return False, r.json().get("error", f"http {r.status_code}")
    except Exception:
        return False, f"http {r.status_code}"


# ── Gated-upload pipeline clients (quarantine → scan → promote) ─────────────────
async def txhub_quarantine(upload_id: str, filename: str, stream, size: int, max_bytes: int = 0):
    """Stream raw upload bytes into the lister's quarantine area (off any share) WITHOUT buffering the
    whole file in memory (Finding 6). `stream` is an async iterator of chunks; `size` is forwarded as the
    Content-Length so the broker (which can't de-chunk) knows how much to read. (data, error)."""
    if max_bytes and size and int(size) > max_bytes:
        return None, f"too large ({int(size)} > {max_bytes} bytes)"
    try:
        async with httpx.AsyncClient(timeout=600.0) as c:
            r = await c.post(STORAGE_BROKER_URL + "/txhub/quarantine",
                             params={"uploadid": upload_id, "filename": filename},
                             content=stream,
                             headers={**_secret_headers(), "Content-Type": "application/octet-stream",
                                      "Content-Length": str(int(size))})
    except Exception as e:
        log.warning("lister_unreachable", error=str(e))
        return None, "lister unreachable"
    if r.status_code == 200:
        return r.json(), None
    try:
        return None, r.json().get("error", f"http {r.status_code}")
    except Exception:
        return None, f"http {r.status_code}"


async def txhub_scan(path: str):
    """AV/EDR-scan a quarantined file. (verdict, error); verdict = {verdict, engine, detail}."""
    try:
        async with httpx.AsyncClient(timeout=120.0) as c:
            r = await c.post(STORAGE_BROKER_URL + "/txhub/scan",
                             json={"path": path}, headers=_secret_headers())
    except Exception as e:
        log.warning("lister_unreachable", error=str(e))
        return None, "lister unreachable"
    if r.status_code == 200:
        return r.json(), None
    try:
        return None, r.json().get("error", f"http {r.status_code}")
    except Exception:
        return None, f"http {r.status_code}"


async def txhub_promote(quarantine_path: str, share_dir: str, dest_rel: str,
                        users: list, groups: list, owner: str = None, quota_bytes: int = None):
    """Move an approved, scanned upload from quarantine into the share (add-only). quota_bytes (>0)
    caps the incoming/ folder — the broker refuses (507) a promote that would exceed it. (data, error)."""
    try:
        async with httpx.AsyncClient(timeout=120.0) as c:
            r = await c.post(STORAGE_BROKER_URL + "/txhub/promote",
                             json={"quarantine_path": quarantine_path, "share_dir": share_dir,
                                   "dest_rel": dest_rel, "users": users, "groups": groups, "owner": owner,
                                   "quota_bytes": quota_bytes},
                             headers=_secret_headers())
    except Exception as e:
        log.warning("lister_unreachable", error=str(e))
        return None, "lister unreachable"
    if r.status_code == 200:
        return r.json(), None
    try:
        j = r.json()
    except Exception:
        return None, f"http {r.status_code}"
    if r.status_code == 507:                                    # folder-quota refusal — enrich the message
        return None, _fmt_bytes(j.get("used_bytes", 0)) + " already in incoming/, this file adds " \
            + _fmt_bytes(j.get("file_bytes", 0)) + " — over the " \
            + _fmt_bytes(j.get("quota_bytes", 0)) + " quota"
    return None, j.get("error", f"http {r.status_code}")


async def txhub_incoming_usage(share_dir: str):
    """Bytes currently under a R/W share's incoming/ folder (root-side, authoritative). (bytes, error)."""
    try:
        async with httpx.AsyncClient(timeout=30.0) as c:
            r = await c.post(STORAGE_BROKER_URL + "/txhub/incoming-usage",
                             json={"share_dir": share_dir}, headers=_secret_headers())
    except Exception as e:
        log.warning("lister_unreachable", error=str(e))
        return None, "lister unreachable"
    if r.status_code == 200:
        return int(r.json().get("bytes", 0)), None
    try:
        return None, r.json().get("error", f"http {r.status_code}")
    except Exception:
        return None, f"http {r.status_code}"


def _fmt_bytes(n: int) -> str:
    """Human byte size for user-facing quota messages (binary units)."""
    try:
        n = float(n or 0)
    except (TypeError, ValueError):
        return "0 B"
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if n < 1024 or unit == "TiB":
            return (f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}")
        n /= 1024


async def txhub_ensure_incoming(share_dir: str, users: list, groups: list, owner: str = None):
    """Create+ACL a R/W share's incoming/ drop folder (the only writable location). Idempotent.
    Returns (ok, error)."""
    try:
        async with httpx.AsyncClient(timeout=30.0) as c:
            r = await c.post(STORAGE_BROKER_URL + "/txhub/ensure-incoming",
                             json={"share_dir": share_dir, "users": users, "groups": groups, "owner": owner},
                             headers=_secret_headers())
    except Exception as e:
        log.warning("lister_unreachable", error=str(e))
        return False, "lister unreachable"
    if r.status_code == 200:
        return True, None
    try:
        return False, r.json().get("error", f"http {r.status_code}")
    except Exception:
        return False, f"http {r.status_code}"


async def txhub_quarantine_remove(path: str):
    """Discard a rejected/consumed quarantine file. (ok, error)."""
    try:
        async with httpx.AsyncClient(timeout=30.0) as c:
            r = await c.post(STORAGE_BROKER_URL + "/txhub/quarantine-remove",
                             json={"path": path}, headers=_secret_headers())
    except Exception as e:
        log.warning("lister_unreachable", error=str(e))
        return False, "lister unreachable"
    return (r.status_code == 200), (None if r.status_code == 200 else f"http {r.status_code}")
