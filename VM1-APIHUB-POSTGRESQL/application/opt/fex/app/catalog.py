"""
app/catalog.py

StarFish catalog client — the fast, advisory index for *listing* internal Lustre
volumes in the file explorer. It is advisory only: the setuid lister
(app/lister.py) is the enforcement point for reads/downloads, so a listing may
show a file the user cannot actually read (the download then 403s).

Dev uses docker/starfish-mock; prod points at real StarFish via the
docker-compose.starfish-real.yml overlay. Queried by USERNAME (Sami's tokens
carry no uid/gid), and the advisory `writable` hint is intentionally dropped.
"""
import os
import stat as statmod
from urllib.parse import quote

import httpx


def _parse_volumes(raw: str) -> list:
    """The Lustre areas to surface, each `volume[:subpath]`. Accepts a JSON-array
    string (`["fz21:", "fz24:"]`) or a plain comma-separated list (`fz21,fz24`)."""
    raw = (raw or "").strip()
    if not raw:
        return []
    raw = raw.replace("[", "").replace("]", "").replace('"', "")
    out, seen = [], set()
    for entry in raw.split(","):
        v = entry.strip()
        if v and v not in seen:
            seen.add(v)
            out.append(v)
    return out


BACKEND      = os.getenv("FEX_CATALOG_BACKEND", "none").strip().lower()
API_URL      = os.getenv("STARFISH_API_URL", "").rstrip("/")
STORAGE_PATH = os.getenv("STARFISH_STORAGE_PATH", "/api/v1/storage")
# TLS verification defaults ON — an operator must EXPLICITLY opt out (Finding 14); the previous
# default-false silently disabled cert validation against an https StarFish endpoint.
VERIFY_SSL   = os.getenv("STARFISH_VERIFY_SSL", "true").strip().lower() not in ("0", "false", "no", "off")
LOCAL_ROOT   = os.getenv("STARFISH_LOCAL_ROOT", "").rstrip("/")
VOLUMES      = _parse_volumes(os.getenv("STARFISH_VOLUMES", ""))
# StarFish REST auth. The API token (format `sf-api-v2:<key>:<secret>`) is a bearer credential.
# Sent only when set, so dev (starfish-mock, no token) behaves exactly as before.
TOKEN        = os.getenv("STARFISH_TOKEN", "").strip()
_AUTH_HEADERS = {"Authorization": f"Bearer {TOKEN}"} if TOKEN else {}


def enabled() -> bool:
    return BACKEND == "starfish" and bool(API_URL)


def volume_roots() -> list:
    """The configured Lustre volumes as explorer root nodes. Each ->
    {vol, subpath, name, path}, where `path` is the real absolute root
    (`/<vol>/<subpath>`, dev-remapped by STARFISH_LOCAL_ROOT)."""
    roots = []
    for entry in VOLUMES:
        vol, _, subpath = entry.partition(":")
        vol = vol.strip()
        subpath = subpath.strip().strip("/")
        if not vol:
            continue
        rel = f"/{vol}" + (f"/{subpath}" if subpath else "")
        roots.append({
            "vol": vol,
            "subpath": subpath,
            "name": f"{vol}/{subpath}" if subpath else vol,
            "path": (LOCAL_ROOT + rel) if LOCAL_ROOT else rel,
        })
    return roots


async def browse(vol: str, subpath: str) -> list:
    """One directory level under a Lustre volume, via StarFish's native browser
    (`GET /api/v1/storage/<vol>/<subpath>`). Advisory metadata only."""
    vol = (vol or "").strip("/")     # volumes are single-segment names; a stray leading '/' would
                                     # produce `/api/v1/storage//<vol>` (double slash -> 404)
    url = STORAGE_PATH.rstrip("/") + "/" + quote(vol)
    if subpath:
        url += "/" + "/".join(quote(p) for p in subpath.split("/"))
    async with httpx.AsyncClient(base_url=API_URL, timeout=15.0, verify=VERIFY_SSL, headers=_AUTH_HEADERS) as c:
        resp = await c.get(url)
    resp.raise_for_status()
    data = resp.json()
    items = data.get("items", []) if isinstance(data, dict) else (data or [])

    out = []
    for it in items:
        name = it.get("Basename") or it.get("fn")
        if not name or name in (".", "..") or name == "txhub_shares":   # hide the txhub share area
            continue
        t = it.get("Type", 0)
        try:
            is_dir = statmod.S_ISDIR(int(t))
        except (TypeError, ValueError):
            is_dir = str(it.get("File-Mode", "")).startswith("d")
        rel = f"{subpath}/{name}" if subpath else name
        real = f"/{vol}/{rel}"
        out.append({
            "vol":      vol,
            "rel_path": rel,
            "path":     (LOCAL_ROOT + real) if LOCAL_ROOT else real,
            "name":     name,
            "type":     "directory" if is_dir else "file",
            "size":     int(it["Size"]) if it.get("Size") is not None else None,
            "mtime":    it.get("MTime"),
        })
    return out
