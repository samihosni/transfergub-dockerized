"""First-class txhub shares: a VCC creates a share (name + recipients), adds hardlinks to
files/folders into it over time, then shares it. The lister does the privileged FS work (mkdir +
hardlink + setfacl, all root) and ACL-pre-checks every add (only files the recipients can already
read at their real path are linked — a hardlink can never grant access; Amt-02). The creating VCC
gets browse (r-x) on the share dir so they can manage it, but is not a recipient."""
import hmac
import os
import re
import secrets
from datetime import timedelta

from fastapi import APIRouter, Request, Depends, HTTPException, Form, Query, File, UploadFile
from fastapi.responses import JSONResponse

from app import db, audit, webdav_pw
from app.logging_conf import log
from app.utils import now_utc, file_path_hash
from app.config import (LUSTRE_LISTER_ROOT, BROKER_SECRET, APP_PASSWORDS_ENABLED,
                        INCOMING_QUOTA_DEFAULT_BYTES, MAX_UPLOAD_BYTES, MAX_PENDING_PER_USER)
from app.auth.session import require_role, require_session, verify_csrf
from app.lister import (
    _to_lister_path, _lister_under_mounts, _nfs_under_mounts, _lister_volume_root,
    txhub_create, txhub_add, txhub_reap, nfs_list, lister_principals,
    txhub_precheck, txhub_remove, txhub_setacl,
    txhub_quarantine, txhub_scan, txhub_promote, txhub_quarantine_remove,
    txhub_ensure_incoming, txhub_incoming_usage, _fmt_bytes,
)
from app.routes.links import _parse_users, _parse_groups
from app.routes.orgs import _org_groups
import app.catalog as catalog

router = APIRouter()


def _parse_org_ids(s: str) -> list:
    """Parse a CSV/space list of organisation ids into a sorted, de-duplicated int list."""
    out = {int(t) for t in re.split(r"[\s,;]+", s or "") if t.strip().isdigit()}
    return sorted(out)

# On-disk container for share dirs under each volume: <volume>/txhub_shares/<slug>. Must match the
# lister's TXHUB_DIRNAME. 0711 (unlistable) so shares can't be enumerated; access is per-share ACL.
TXHUB_SHARES_DIR = "txhub_shares"


@router.get("/api/lustre-volumes")
async def lustre_volumes(request: Request, user: dict = Depends(require_role(["VCC_USER", "ZA_USER"]))):
    """Lustre volumes a share can be created on (a share lives on ONE volume; all its
    files must come from that same volume — same filesystem, for hardlinks)."""
    vols = catalog.volume_roots() if catalog.enabled() else []
    return {"volumes": [{"name": v.get("name") or v.get("vol"), "path": v.get("path")} for v in vols]}


@router.get("/api/principals")
async def principals(request: Request, user: dict = Depends(require_role(["VCC_USER", "ZA_USER"]))):
    """Directory (SSSD/NSS) users + groups for the recipient pickers, enumerated via the lister.
    Pre-loaded choices, not free text — so a share only ever targets real principals. Falls back to
    an empty list (the picker still allows manual entry) if the lister/SSSD can't enumerate."""
    data, err = await lister_principals()
    d = data or {}
    users  = sorted({(u.get("name") or "").lower() for u in d.get("users", [])  if u.get("name")})
    groups = sorted({ g.get("name")                for g in d.get("groups", []) if g.get("name")})
    # group -> member usernames, so the picker can show who a selected group already covers.
    group_members = {g["name"]: sorted((m or "").lower() for m in (g.get("members") or []))
                     for g in d.get("groups", []) if g.get("name")}
    return {"users": users, "groups": groups, "group_members": group_members, "error": err}


def _uname(user: dict) -> str:
    return (user.get("user_id", "").split("@", 1)[0] or "")


def _slugify(name: str) -> str:
    """Readable, path-safe dir name from a share name ('SEED denso B' -> 'seed-denso-b')."""
    s = re.sub(r"[^a-z0-9]+", "-", (name or "").lower()).strip("-")
    return s[:48] or "share"


async def _unique_slug(name: str) -> str:
    """A _slugify(name) made globally unique against txhub_shares.slug (appends -2, -3, …)."""
    base = _slugify(name)
    slug, i = base, 1
    while await db.pg_pool.fetchval("SELECT 1 FROM txhub_shares WHERE slug=$1", slug):
        i += 1
        slug = f"{base}-{i}"
    return slug


async def _active_share(nid: int, user: dict):
    """Fetch an active share, or raise 404. Any internal VCC/ZA may manage any share (team view) —
    the route's require_role already gates to internal staff, and every action is audited with the
    real actor. (No per-owner lock for now; tighten here if shares should be owner-only editable.)"""
    row = await db.pg_pool.fetchrow("SELECT * FROM txhub_shares WHERE id=$1", nid)
    if not row or row["status"] != "active":
        raise HTTPException(status_code=404, detail="Share not found")
    return row


async def _resolve_sources(paths: list[str]) -> list[str]:
    """Explorer paths/coordinates -> real Lustre paths, Lustre-only + under a lister mount."""
    reals = []
    for p in paths:
        real = _to_lister_path(p)
        if not _lister_under_mounts(real):
            raise HTTPException(status_code=400, detail=f"Not available: {p}")
        if _nfs_under_mounts(real):
            raise HTTPException(status_code=400, detail="txhub shares are Lustre-only")
        reals.append(real)
    return reals


_WEBDAV_MODES  = {"off", "sssd", "app_password"}
_WEBDAV_SCOPES = {"shared", "per_recipient"}


def _validate_webdav_auth(mode: str, scope: str):
    """Normalize + validate the per-share WebDAV auth choice. 'off' = WebDAV mounting
    disabled for the share; 'sssd' = the recipient authenticates with their directory
    password (via the SSSD sidecar); 'app_password' = a random secret we issue, scoped
    either 'shared' (one per share) or 'per_recipient' (each recipient self-issues their
    own). Returns (mode, scope|None)."""
    mode  = (mode or "sssd").strip().lower()
    scope = (scope or "").strip().lower()
    if mode not in _WEBDAV_MODES:
        raise HTTPException(status_code=400, detail="webdav_auth_mode must be 'off', 'sssd', or 'app_password'")
    if mode in ("off", "sssd"):
        return mode, None
    if not APP_PASSWORDS_ENABLED:
        raise HTTPException(status_code=400, detail="TransferHUB app-passwords are disabled on this deployment")
    if scope not in _WEBDAV_SCOPES:
        raise HTTPException(status_code=400,
                            detail="app-password shares need webdav_pw_scope 'shared' or 'per_recipient'")
    return mode, scope


_HTTPS_MODES = {"off", "sssd", "app_password"}


def _validate_https_auth(mode: str, scope: str):
    """Validate the per-share DIRECT HTTPS download auth (independent of WebDAV).
    'off' = portal-only (default); 'sssd' = directory password; 'app_password' =
    the share's issued secret (scope shared | per_recipient). Returns (mode, scope|None)."""
    mode  = (mode or "off").strip().lower()
    scope = (scope or "").strip().lower()
    if mode not in _HTTPS_MODES:
        raise HTTPException(status_code=400,
                            detail="https_auth_mode must be 'off', 'sssd', or 'app_password'")
    if mode != "app_password":
        return mode, None
    if not APP_PASSWORDS_ENABLED:
        raise HTTPException(status_code=400, detail="TransferHUB app-passwords are disabled on this deployment")
    if scope not in _WEBDAV_SCOPES:
        raise HTTPException(status_code=400,
                            detail="app-password HTTPS needs https_pw_scope 'shared' or 'per_recipient'")
    return mode, scope


_SFTP_MODES = {"off", "sssd"}


def _validate_sftp_auth(mode: str) -> str:
    """Validate the per-share SFTP/SCP/rsync (SSH) access mode. 'off' = not exposed over SSH
    (default); 'sssd' = recipients pull it with their directory password via the sftp-gateway (which
    runs the session as them, so the kernel ACL enforces — Amt-02). Download-only; keys/app-password
    come later. Returns the normalized mode."""
    mode = (mode or "off").strip().lower()
    if mode not in _SFTP_MODES:
        raise HTTPException(status_code=400, detail="sftp_auth_mode must be 'off' or 'sssd'")
    return mode


@router.post("/action/share/new")
async def share_new(
    request: Request,
    name:             str = Form(...),
    recipient_orgs:   str = Form(""),        # CSV of organisation ids (recipients = their groups)
    volume:           str = Form(""),
    webdav_auth_mode: str = Form("sssd"),   # 'sssd' | 'app_password'
    webdav_pw_scope:  str = Form(""),       # 'shared' | 'per_recipient' (app_password only)
    https_auth_mode:  str = Form("off"),    # 'off' | 'sssd' | 'app_password'
    https_pw_scope:   str = Form(""),       # 'shared' | 'per_recipient' (app_password only)
    sftp_auth_mode:   str = Form("off"),    # 'off' | 'sssd' (SFTP/SCP/rsync download)
    access_mode:      str = Form("ro"),     # 'ro' | 'rw' (rw = accepts gated uploads)
    csrf_token:       str = Form(...),
    user: dict = Depends(require_role(["VCC_USER", "ZA_USER"])),
):
    if not verify_csrf(request, csrf_token):
        raise HTTPException(status_code=403, detail="CSRF check failed")
    name = (name or "").strip()
    if not name:
        raise HTTPException(status_code=400, detail="A share name is required")
    # Recipients are ORGANISATIONS. recipient_groups is the DERIVED union of their groups (the applied
    # ACL + what every recipiency check reads); recipient_users stays empty (orgs contain no users).
    org_ids = _parse_org_ids(recipient_orgs)
    if not org_ids:
        raise HTTPException(status_code=400, detail="At least one organisation is required")
    users  = []
    groups = await _org_groups(org_ids)
    mode, scope   = _validate_webdav_auth(webdav_auth_mode, webdav_pw_scope)
    hmode, hscope = _validate_https_auth(https_auth_mode, https_pw_scope)
    smode = _validate_sftp_auth(sftp_auth_mode)
    amode = (access_mode or "ro").strip().lower()
    if amode not in ("ro", "rw"):
        raise HTTPException(status_code=400, detail="access_mode must be 'ro' or 'rw'")
    lister_root = _lister_volume_root(_to_lister_path(volume)) if volume else LUSTRE_LISTER_ROOT
    if not lister_root:
        raise HTTPException(status_code=400, detail="Could not resolve a Lustre volume for the share")
    # Store the USER-FACING volume (e.g. /fz21) for display; `lister_root` is the resolved lister mount
    # (in dev every volume collapses onto LUSTRE_LISTER_ROOT) and is only used for the FS ops. In prod
    # the two are identical — but we must not persist the internal /mnt/remote_tmp path as the volume.
    display_vol = (volume or lister_root).rstrip("/") or lister_root
    slug = await _unique_slug(name)          # readable, unique dir name (e.g. seed-denso-b)

    res, err = await txhub_create(lister_root, [], users, groups, owner=_uname(user), slug=slug)
    if err or not res:
        code = 502 if (err or "").startswith("lister unreachable") else 400
        raise HTTPException(status_code=code, detail=f"Could not create the share: {err or 'unknown error'}")

    # A read-write share gets an incoming/ drop folder — the ONLY place recipients may upload into.
    if amode == "rw":
        ok, ierr = await txhub_ensure_incoming(res["share_dir"], users, groups, owner=_uname(user))
        if not ok:
            code = 502 if (ierr or "").startswith("lister unreachable") else 400
            raise HTTPException(status_code=code, detail=f"Could not create the upload folder: {ierr or 'unknown error'}")

    # Mint the ONE shared secret now (returned ONCE) if EITHER channel is
    # app_password+shared — it is cross-channel. per_recipient secrets are self-issued later.
    need_shared = (mode == "app_password" and scope == "shared") or \
                  (hmode == "app_password" and hscope == "shared")
    shared_secret = webdav_pw.generate() if need_shared else None
    pw_hash = webdav_pw.hash_pw(shared_secret) if shared_secret else None
    # Keep the shared secret encrypted at rest too, so recipients can reveal it from their portal.
    pw_enc  = webdav_pw.encrypt(shared_secret) if shared_secret else None

    role = "VCC_USER" if "VCC_USER" in user["roles"] else "ZA_USER"
    nid = await db.pg_pool.fetchval(
        """INSERT INTO txhub_shares
             (slug, name, share_dir, volume, created_by, created_by_role,
              recipient_users, recipient_groups, recipient_orgs, ephemeral,
              webdav_auth_mode, webdav_pw_scope, webdav_pw_hash,
              https_auth_mode, https_pw_scope, access_mode, webdav_pw_enc, sftp_auth_mode)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,false,$10,$11,$12,$13,$14,$15,$16,$17) RETURNING id""",
        res["share_id"], name, res["share_dir"], display_vol, user["user_id"], role, users, groups,
        org_ids, mode, scope, pw_hash, hmode, hscope, amode, pw_enc, smode)
    await audit.record("share.create", category=audit.ADMIN, target=res["share_dir"],
                       target_type="share", target_id=nid,
                       detail={"name": name, "recipient_orgs": org_ids, "recipient_groups": groups,
                               "webdav_auth_mode": mode, "webdav_pw_scope": scope,
                               "https_auth_mode": hmode, "https_pw_scope": hscope,
                               "sftp_auth_mode": smode},
                       **audit.ctx(request, user))
    out = {"status": "success", "id": nid, "name": name,
           "recipients": {"orgs": org_ids, "groups": groups},
           "webdav_auth_mode": mode, "webdav_pw_scope": scope,
           "https_auth_mode": hmode, "https_pw_scope": hscope, "sftp_auth_mode": smode}
    if shared_secret:
        out["webdav_password"] = shared_secret   # shown once; not recoverable
    return out


@router.post("/action/share/{nid}/auth")
async def share_auth(nid: int, request: Request,
                     webdav_auth_mode: str = Form("sssd"),
                     webdav_pw_scope:  str = Form(""),
                     https_auth_mode:  str = Form("off"),
                     https_pw_scope:   str = Form(""),
                     sftp_auth_mode:   str = Form("off"),
                     csrf_token:       str = Form(...),
                     user: dict = Depends(require_role(["VCC_USER", "ZA_USER"]))):
    """Set a share's authentication for BOTH channels — WebDAV (mount) and direct HTTPS
    download — in one call (team view). The shared app-password and per-recipient secrets
    are cross-channel: we mint the shared secret once if EITHER channel newly needs it and
    none exists (returned ONCE), clear it when no channel uses shared, and drop per-recipient
    secrets when no channel uses per_recipient. Identity/setuid is unchanged in every mode."""
    if not verify_csrf(request, csrf_token):
        raise HTTPException(status_code=403, detail="CSRF check failed")
    n = await _active_share(nid, user)
    wmode, wscope = _validate_webdav_auth(webdav_auth_mode, webdav_pw_scope)
    hmode, hscope = _validate_https_auth(https_auth_mode, https_pw_scope)
    smode = _validate_sftp_auth(sftp_auth_mode)

    need_shared  = (wmode == "app_password" and wscope == "shared") or \
                   (hmode == "app_password" and hscope == "shared")
    need_peruser = (wmode == "app_password" and wscope == "per_recipient") or \
                   (hmode == "app_password" and hscope == "per_recipient")

    shared_secret = None
    async with db.pg_pool.acquire() as conn:
        async with conn.transaction():
            await conn.execute(
                """UPDATE txhub_shares SET webdav_auth_mode=$1, webdav_pw_scope=$2,
                        https_auth_mode=$3, https_pw_scope=$4, sftp_auth_mode=$5 WHERE id=$6""",
                wmode, wscope, hmode, hscope, smode, nid)
            if need_shared and not n["webdav_pw_hash"]:
                shared_secret = webdav_pw.generate()
                await conn.execute("UPDATE txhub_shares SET webdav_pw_hash=$1, webdav_pw_enc=$2 WHERE id=$3",
                                   webdav_pw.hash_pw(shared_secret), webdav_pw.encrypt(shared_secret), nid)
            elif not need_shared:
                await conn.execute("UPDATE txhub_shares SET webdav_pw_hash=NULL, webdav_pw_enc=NULL WHERE id=$1", nid)
            if not need_peruser:
                await conn.execute("DELETE FROM txhub_webdav_passwords WHERE share_id=$1", nid)
    await audit.record("share.auth", category=audit.ADMIN, target=n["share_dir"],
                       target_type="share", target_id=nid,
                       detail={"webdav_auth_mode": wmode, "webdav_pw_scope": wscope,
                               "https_auth_mode": hmode, "https_pw_scope": hscope,
                               "sftp_auth_mode": smode},
                       **audit.ctx(request, user))
    out = {"status": "success", "webdav_auth_mode": wmode, "webdav_pw_scope": wscope,
           "https_auth_mode": hmode, "https_pw_scope": hscope, "sftp_auth_mode": smode}
    if shared_secret:
        out["webdav_password"] = shared_secret
    return out


@router.post("/action/share/{nid}/webdav-secret")
async def share_webdav_secret(nid: int, request: Request, csrf_token: str = Form(...),
                              user: dict = Depends(require_role(["VCC_USER", "ZA_USER"]))):
    """Rotate the SHARED WebDAV app-password for a share (team view). Returns the new
    secret ONCE. Only valid when the share uses app_password + shared."""
    if not verify_csrf(request, csrf_token):
        raise HTTPException(status_code=403, detail="CSRF check failed")
    n = await _active_share(nid, user)
    if (n["webdav_auth_mode"] or "sssd") != "app_password" or n["webdav_pw_scope"] != "shared":
        raise HTTPException(status_code=400, detail="This share does not use a shared WebDAV app-password")
    secret = webdav_pw.generate()
    await db.pg_pool.execute("UPDATE txhub_shares SET webdav_pw_hash=$1, webdav_pw_enc=$2 WHERE id=$3",
                             webdav_pw.hash_pw(secret), webdav_pw.encrypt(secret), nid)
    await audit.record("share.webdav_secret", category=audit.ADMIN, target=n["share_dir"],
                       target_type="share", target_id=nid, detail={"scope": "shared"},
                       **audit.ctx(request, user))
    return {"status": "success", "webdav_password": secret}


async def _my_password_ctx(nid: int, user: dict):
    """Shared gate for the recipient self-service password endpoints: the share must use
    per-recipient app-passwords on some channel, and the caller must be a recipient.
    Returns (share_row, bare_username)."""
    n = await db.pg_pool.fetchrow(
        "SELECT id, share_dir, status, recipient_users, recipient_groups, "
        "webdav_auth_mode, webdav_pw_scope, https_auth_mode, https_pw_scope "
        "FROM txhub_shares WHERE id=$1", nid)
    if not n or n["status"] != "active":
        raise HTTPException(status_code=404, detail="Share not found")
    # The per-recipient secret is cross-channel: allowed if EITHER channel uses it.
    w_per = (n["webdav_auth_mode"] or "sssd") == "app_password" and n["webdav_pw_scope"] == "per_recipient"
    h_per = (n["https_auth_mode"] or "off") == "app_password" and n["https_pw_scope"] == "per_recipient"
    if not (w_per or h_per):
        raise HTTPException(status_code=400, detail="This share does not use per-user TransferHUB passwords")
    uname   = (user.get("user_id", "").split("@", 1)[0] or "").lower()
    ugroups = set(user.get("groups") or [])
    r_users  = {u.lower() for u in (n["recipient_users"] or [])}
    r_groups = set(n["recipient_groups"] or [])
    if uname not in r_users and not (ugroups & r_groups):
        raise HTTPException(status_code=403, detail="You are not a recipient of this share")
    return n, uname


@router.get("/action/share/{nid}/my-webdav-password")
async def get_my_webdav_password(nid: int, request: Request, user: dict = Depends(require_session)):
    """Reveal MY current WebDAV app-password for this share (decrypted from at-rest
    storage). Only the owner — a recipient — ever sees their own. Returns a null password
    if they haven't generated one yet."""
    n, uname = await _my_password_ctx(nid, user)
    row = await db.pg_pool.fetchrow(
        "SELECT pw_enc, revoked_at FROM txhub_webdav_passwords WHERE share_id=$1 AND username=$2",
        n["id"], uname)
    pw = webdav_pw.decrypt(row["pw_enc"]) if (row and row["revoked_at"] is None) else None
    return {"status": "success", "username": uname, "webdav_password": pw}


@router.post("/action/share/{nid}/my-webdav-password")
async def share_my_webdav_password(nid: int, request: Request, csrf_token: str = Form(...),
                                   user: dict = Depends(require_session)):
    """Recipient self-service: mint/RESET my own WebDAV app-password for a share that uses
    per-recipient app-passwords. Replaces any previous one. Stored hashed (for verification)
    AND encrypted (so I can reveal/copy it later). Returns the new secret."""
    if not verify_csrf(request, csrf_token):
        raise HTTPException(status_code=403, detail="CSRF check failed")
    n, uname = await _my_password_ctx(nid, user)
    secret = webdav_pw.generate()
    await db.pg_pool.execute(
        """INSERT INTO txhub_webdav_passwords (share_id, username, pw_hash, pw_enc)
           VALUES ($1,$2,$3,$4)
           ON CONFLICT (share_id, username)
           DO UPDATE SET pw_hash=EXCLUDED.pw_hash, pw_enc=EXCLUDED.pw_enc,
                         created_at=now(), revoked_at=NULL, last_used_at=NULL""",
        n["id"], uname, webdav_pw.hash_pw(secret), webdav_pw.encrypt(secret))
    await audit.record("webdav.password_issue", category=audit.ADMIN, target=n["share_dir"],
                       target_type="share", target_id=n["id"], detail={"scope": "per_recipient"},
                       **audit.ctx(request, user))
    return {"status": "success", "username": uname, "webdav_password": secret}


async def _shared_password_ctx(nid: int, user: dict):
    """Gate for the recipient-facing SHARED-secret reveal: the share must use a shared app-password
    on some channel, and the caller must be a recipient. Returns the share row. Read-only — recipients
    never rotate the shared secret (that stays curator-only via /webdav-secret)."""
    n = await db.pg_pool.fetchrow(
        "SELECT id, share_dir, status, recipient_users, recipient_groups, webdav_pw_enc, "
        "webdav_auth_mode, webdav_pw_scope, https_auth_mode, https_pw_scope "
        "FROM txhub_shares WHERE id=$1", nid)
    if not n or n["status"] != "active":
        raise HTTPException(status_code=404, detail="Share not found")
    w_shared = (n["webdav_auth_mode"] or "sssd") == "app_password" and n["webdav_pw_scope"] == "shared"
    h_shared = (n["https_auth_mode"] or "off") == "app_password" and n["https_pw_scope"] == "shared"
    if not (w_shared or h_shared):
        raise HTTPException(status_code=400, detail="This share does not use a shared TransferHUB password")
    uname   = (user.get("user_id", "").split("@", 1)[0] or "").lower()
    ugroups = set(user.get("groups") or [])
    r_users  = {u.lower() for u in (n["recipient_users"] or [])}
    r_groups = set(n["recipient_groups"] or [])
    if uname not in r_users and not (ugroups & r_groups):
        raise HTTPException(status_code=403, detail="You are not a recipient of this share")
    return n


@router.get("/action/share/{nid}/shared-webdav-password")
async def get_shared_webdav_password(nid: int, request: Request, user: dict = Depends(require_session)):
    """Reveal the share's SHARED TransferHUB password to a RECIPIENT (read-only). The secret is kept
    encrypted at rest, so a recipient can come back and view/copy it from their portal at any time —
    but only an internal curator can rotate it (§/webdav-secret). Returns a null password for shares
    created before this was stored (rotate once to populate it)."""
    n = await _shared_password_ctx(nid, user)
    pw = webdav_pw.decrypt(n["webdav_pw_enc"]) if n["webdav_pw_enc"] else None
    return {"status": "success", "webdav_password": pw}


# ── R/O ↔ R/W access mode ───────────────────────────────────────────────────
@router.post("/action/share/{nid}/access-mode")
async def share_access_mode(nid: int, request: Request, access_mode: str = Form(...),
                            csrf_token: str = Form(...),
                            user: dict = Depends(require_role(["VCC_USER", "ZA_USER"]))):
    """Toggle a share between read-only and read-write (accepts gated uploads)."""
    if not verify_csrf(request, csrf_token):
        raise HTTPException(status_code=403, detail="CSRF check failed")
    n = await _active_share(nid, user)
    amode = (access_mode or "ro").strip().lower()
    if amode not in ("ro", "rw"):
        raise HTTPException(status_code=400, detail="access_mode must be 'ro' or 'rw'")
    # Turning uploads ON provisions the incoming/ drop folder (idempotent) with the current recipient
    # ACL, so it appears in recipients' browse/mount. Turning them OFF leaves it in place (harmless;
    # any approved uploads it holds stay readable, and re-enabling reuses it).
    if amode == "rw":
        owner_uname = (n["created_by"] or "").split("@", 1)[0] or _uname(user)
        ok, ierr = await txhub_ensure_incoming(n["share_dir"], [], list(n["recipient_groups"]), owner=owner_uname)
        if not ok:
            code = 502 if (ierr or "").startswith("lister unreachable") else 400
            raise HTTPException(status_code=code, detail=f"Could not create the upload folder: {ierr or 'unknown error'}")
    await db.pg_pool.execute("UPDATE txhub_shares SET access_mode=$1 WHERE id=$2", amode, nid)
    await audit.record("share.access_mode", category=audit.ADMIN, target=n["share_dir"],
                       target_type="share", target_id=nid, detail={"access_mode": amode},
                       **audit.ctx(request, user))
    return {"status": "success", "access_mode": amode}


# ── incoming/ folder quota (R/W shares) ──────────────────────────────────────
@router.post("/action/share/{nid}/quota")
async def share_quota(nid: int, request: Request, quota_bytes: str = Form(...),
                      csrf_token: str = Form(...),
                      user: dict = Depends(require_role(["VCC_USER", "ZA_USER"]))):
    """Set a R/W share's incoming/ folder quota (bytes). '' / 'default' inherits the global default;
    an integer otherwise (0 = unlimited). Content already in incoming/ is never touched — the cap is
    checked only against future uploads/promotes."""
    if not verify_csrf(request, csrf_token):
        raise HTTPException(status_code=403, detail="CSRF check failed")
    n = await _active_share(nid, user)
    q = _parse_quota(quota_bytes)
    await db.pg_pool.execute("UPDATE txhub_shares SET incoming_quota_bytes=$1 WHERE id=$2", q, nid)
    await audit.record("share.quota", category=audit.ADMIN, target=n["share_dir"],
                       target_type="share", target_id=nid,
                       detail={"incoming_quota_bytes": q, "effective_bytes": _effective_quota(q)},
                       **audit.ctx(request, user))
    return {"status": "success", "incoming_quota_bytes": q, "effective_quota_bytes": _effective_quota(q)}


# ── Gated uploads: recipient contributes → quarantine → AV scan → pending ────
TXHUB_INCOMING = "incoming"        # the ONLY writable folder in a R/W share (mirrors the broker)


def _effective_quota(row_quota) -> int:
    """A share's effective incoming/ folder quota in bytes: the per-share value if set, else the
    global default (FEX_INCOMING_QUOTA_DEFAULT_BYTES). 0 (either place) means unlimited."""
    q = row_quota if row_quota is not None else INCOMING_QUOTA_DEFAULT_BYTES
    try:
        return max(0, int(q or 0))
    except (TypeError, ValueError):
        return 0


def _parse_quota(raw: str):
    """Parse the editor's quota field into a stored value: '' / 'default' → None (inherit default);
    an integer number of BYTES otherwise (0 = unlimited). Rejects negatives / non-numbers (400)."""
    s = (raw or "").strip().lower()
    if s in ("", "default"):
        return None
    try:
        v = int(s)
    except ValueError:
        raise HTTPException(status_code=400, detail="Quota must be a whole number of bytes (0 = unlimited)")
    if v < 0:
        raise HTTPException(status_code=400, detail="Quota cannot be negative")
    return v


async def _incoming_room(share_id: int, share_dir: str, quota_bytes: int, incoming: int) -> None:
    """Pre-check the folder quota at upload time (fast partner feedback before we quarantine bytes).
    Projected usage = promoted files already in incoming/ + still-pending uploads + this new file.
    Authoritative enforcement is the root promote guard; this only rejects the obvious over-quota case."""
    if not quota_bytes or quota_bytes <= 0:
        return
    used, _ = await txhub_incoming_usage(share_dir)             # promoted bytes in incoming/
    used = used or 0
    pending = await db.pg_pool.fetchval(
        "SELECT COALESCE(SUM(size_bytes),0) FROM txhub_uploads "
        "WHERE share_id=$1 AND status IN ('scanning','pending')", share_id) or 0
    if used + int(pending) + int(incoming) > quota_bytes:
        raise HTTPException(status_code=507, detail=(
            "The share's incoming/ folder is full — "
            f"{_fmt_bytes(used + int(pending))} of the {_fmt_bytes(quota_bytes)} quota is in use "
            "(including uploads awaiting review). Ask a curator to review or raise the quota."))


def _clean_rel(p: str) -> str:
    return "/".join(seg for seg in (p or "").strip().split("/") if seg not in ("", ".", ".."))


def _incoming_dest(rel: str) -> str:
    """Normalize a cleaned upload rel-path to live UNDER the share's incoming/ folder — the sole
    writable area of a R/W share. A leading 'incoming/' the client already included is folded in (not
    doubled). Raises 400 if nothing but the folder is left (no filename)."""
    parts = [seg for seg in _clean_rel(rel).split("/") if seg]
    if parts and parts[0] == TXHUB_INCOMING:
        parts = parts[1:]
    if not parts:
        raise HTTPException(status_code=400, detail="Upload has no filename")
    return TXHUB_INCOMING + "/" + "/".join(parts)


async def _ingest_upload(share_id, share_dir, uname, dest_rel, channel, stream, size, ip=None, quota_bytes=0):
    """Shared ingest for ALL upload channels: enforce the per-upload size ceiling, the per-user pending
    cap, and the incoming/ folder quota; STREAM the bytes into quarantine (never buffered whole in
    memory — Finding 6); AV/EDR-scan them; and register a txhub_uploads row (clean→pending review,
    infected/error→discarded). `size` is the declared Content-Length. Returns the status payload."""
    if MAX_UPLOAD_BYTES and size and int(size) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail=f"Upload exceeds the {MAX_UPLOAD_BYTES}-byte limit")
    if MAX_PENDING_PER_USER:                       # cap on how many a recipient can park awaiting review
        pending = await db.pg_pool.fetchval(
            "SELECT count(*) FROM txhub_uploads WHERE uploaded_by=$1 AND status IN ('scanning','pending')",
            uname) or 0
        if pending >= MAX_PENDING_PER_USER:
            raise HTTPException(status_code=429,
                                detail="Too many uploads awaiting review — wait for a reviewer or reject some.")
    await _incoming_room(share_id, share_dir, quota_bytes, int(size or 0))   # 507 if the folder is full
    filename = os.path.basename(dest_rel) or "upload.bin"
    q, err = await txhub_quarantine(secrets.token_urlsafe(12), filename, stream, int(size or 0), MAX_UPLOAD_BYTES)
    if err or not q:
        code = 413 if "too large" in (err or "") else 502
        raise HTTPException(status_code=code, detail=f"Quarantine failed: {err or 'unknown'}")
    qpath, size = q["path"], q.get("size", size)
    up_id = await db.pg_pool.fetchval(
        """INSERT INTO txhub_uploads (share_id, uploaded_by, filename, dest_rel_path,
             quarantine_path, size_bytes, channel, status)
           VALUES ($1,$2,$3,$4,$5,$6,$7,'scanning') RETURNING id""",
        share_id, uname, filename, dest_rel, qpath, size, channel)
    # Synchronous AV/EDR scan for now (small demo files); an async worker is a later refinement.
    verdict, serr = await txhub_scan(qpath)
    v      = (verdict or {}).get("verdict") if not serr else "error"
    engine = (verdict or {}).get("engine", "clamav")
    detail = (verdict or {}).get("detail", serr or "scan error")
    new_status = {"clean": "pending", "infected": "infected"}.get(v, "error")
    if new_status != "pending":
        await txhub_quarantine_remove(qpath)          # not clean → drop the bytes now
    await db.pg_pool.execute(
        "UPDATE txhub_uploads SET status=$1, scan_engine=$2, scan_result=$3, scanned_at=now() WHERE id=$4",
        new_status, engine, ("clean" if v == "clean" else detail), up_id)
    await audit.record("upload.submit", category=audit.TRANSFER, actor=uname, actor_roles=[],
                       source=channel, ip=ip, target=share_dir, target_type="share", target_id=share_id,
                       detail={"file": dest_rel, "status": new_status, "scan": detail, "channel": channel})
    return {"status": new_status, "upload_id": up_id, "file": dest_rel,
            "scan": {"engine": engine, "result": "clean" if v == "clean" else detail}}


@router.post("/action/share/{nid}/upload")
async def share_upload(nid: int, request: Request, file: UploadFile = File(...),
                       path: str = Form(""), csrf_token: str = Form(...),
                       user: dict = Depends(require_session)):
    """Portal channel: a recipient contributes a file into a R/W share. It is quarantined +
    AV/EDR-scanned and does NOT appear in the share until an internal reviewer approves it. Writes are
    confined to the share's incoming/ folder: `path` is an optional subfolder WITHIN incoming/."""
    if not verify_csrf(request, csrf_token):
        raise HTTPException(status_code=403, detail="CSRF check failed")
    n = await db.pg_pool.fetchrow(
        "SELECT id, share_dir, status, access_mode, incoming_quota_bytes, recipient_users, recipient_groups "
        "FROM txhub_shares WHERE id=$1", nid)
    if not n or n["status"] != "active":
        raise HTTPException(status_code=404, detail="Share not found")
    if (n["access_mode"] or "ro") != "rw":
        raise HTTPException(status_code=403, detail="This share is read-only")
    uname   = (user.get("user_id", "").split("@", 1)[0] or "").lower()
    ugroups = set(user.get("groups") or [])
    if uname not in {u.lower() for u in (n["recipient_users"] or [])} and not (ugroups & set(n["recipient_groups"] or [])):
        raise HTTPException(status_code=403, detail="You are not a recipient of this share")
    filename = os.path.basename(file.filename or "upload.bin") or "upload.bin"
    folder   = _clean_rel(path)
    dest_rel = _incoming_dest(f"{folder}/{filename}" if folder else filename)
    # Measure the spooled upload without pulling it into memory (Starlette already spilled the multipart
    # part to a temp file), then stream it to quarantine in chunks (Finding 6).
    sf = file.file
    sf.seek(0, os.SEEK_END); size = sf.tell(); sf.seek(0)
    if size <= 0:
        raise HTTPException(status_code=400, detail="Empty file")
    async def _portal_stream():
        while True:
            chunk = await file.read(262144)
            if not chunk:
                break
            yield chunk
    return await _ingest_upload(n["id"], n["share_dir"], uname, dest_rel, "portal", _portal_stream(), size,
                                ip=audit.client_ip(request), quota_bytes=_effective_quota(n["incoming_quota_bytes"]))


@router.api_route("/internal/upload", methods=["POST", "PUT"])
async def internal_upload(request: Request):
    """WebDAV-PUT and CLI channels funnel here from the datamover AFTER the sidecar has authenticated
    the mount/CLI credential and verified recipiency. Secret-gated + X-User trusted from that gate.
    Token + destination come from the original URI (/dav/<token>/<dest> or /share-upload/<token>/<dest>)."""
    # Fail CLOSED if the secret is unset — compare_digest("", "") is True, so an empty header would
    # otherwise authorize this X-User-trusting endpoint (Finding 4).
    if not BROKER_SECRET or not hmac.compare_digest(request.headers.get("X-Broker-Secret", ""), BROKER_SECRET):
        raise HTTPException(status_code=403, detail="forbidden")
    uname = (request.headers.get("X-User", "").split("@", 1)[0] or "").strip().lower()
    uri   = (request.headers.get("X-Original-URI", "") or "").split("?", 1)[0]
    parts = uri.lstrip("/").split("/")
    if len(parts) < 3 or parts[0] not in ("dav", "share-upload"):
        raise HTTPException(status_code=400, detail="bad upload URI")
    token, dest_rel = parts[1], _clean_rel("/".join(parts[2:]))
    channel = "webdav" if parts[0] == "dav" else "cli"
    if not uname or not token or not dest_rel:
        raise HTTPException(status_code=400, detail="missing user/token/destination")
    row = await db.pg_pool.fetchrow(
        "SELECT n.id, n.share_dir, n.status, n.access_mode, n.incoming_quota_bytes "
        "FROM links l JOIN txhub_shares n ON n.id=l.share_id "
        "WHERE l.dm_token=$1 AND l.status='active' AND l.expires_at > now()", token)
    if not row or row["status"] != "active":
        raise HTTPException(status_code=404, detail="unknown share")
    if (row["access_mode"] or "ro") != "rw":
        raise HTTPException(status_code=403, detail="This share is read-only")
    # Mount/CLI carry an explicit destination path; a R/W share only accepts writes into incoming/.
    # (The portal channel auto-scopes; here we reject an out-of-incoming target with a clear error.)
    if (dest_rel.split("/", 1)[0] if dest_rel else "") != TXHUB_INCOMING:
        raise HTTPException(status_code=403, detail="Uploads must go into the share's 'incoming/' folder")
    dest_rel = _incoming_dest(dest_rel)
    # Mount/CLI bodies carry a Content-Length; stream them straight through to quarantine (Finding 6).
    size = int(request.headers.get("content-length") or 0)
    if size <= 0:
        raise HTTPException(status_code=400, detail="empty body")
    return await _ingest_upload(row["id"], row["share_dir"], uname, dest_rel, channel, request.stream(), size,
                                ip=audit.client_ip(request),
                                quota_bytes=_effective_quota(row["incoming_quota_bytes"]))


@router.get("/api/uploads")
async def list_uploads(request: Request, user: dict = Depends(require_role(["VCC_USER", "ZA_USER"]))):
    """Internal upload-approval queue: pending (clean, awaiting review) first, then recent
    infected/approved/rejected, across all shares."""
    rows = await db.pg_pool.fetch(
        """SELECT u.id, u.share_id, u.uploaded_by, u.filename, u.dest_rel_path, u.size_bytes,
                  u.channel, u.status, u.scan_engine, u.scan_result, u.created_at, u.reviewed_by,
                  n.name AS share_name
             FROM txhub_uploads u JOIN txhub_shares n ON n.id = u.share_id
            ORDER BY (u.status='pending') DESC, u.created_at DESC LIMIT 200""")
    return {"uploads": [{
        "id": r["id"], "share_id": r["share_id"], "share_name": r["share_name"],
        "uploaded_by": r["uploaded_by"], "file": r["dest_rel_path"], "filename": r["filename"],
        "size_bytes": r["size_bytes"], "channel": r["channel"], "status": r["status"],
        "scan_engine": r["scan_engine"], "scan_result": r["scan_result"],
        "created_at": r["created_at"].isoformat() if r["created_at"] else None,
        "reviewed_by": (r["reviewed_by"] or "").split("@", 1)[0] if r["reviewed_by"] else None,
    } for r in rows]}


@router.post("/action/upload/{uid}/approve")
async def approve_upload(uid: int, request: Request, csrf_token: str = Form(...),
                         user: dict = Depends(require_role(["VCC_USER", "ZA_USER"]))):
    """Approve a clean, pending upload: the lister moves it from quarantine into the share at the
    uploader-chosen path (add-only) and grants recipients read. Audited."""
    if not verify_csrf(request, csrf_token):
        raise HTTPException(status_code=403, detail="CSRF check failed")
    u = await db.pg_pool.fetchrow(
        """SELECT u.id, u.share_id, u.quarantine_path, u.dest_rel_path, u.uploaded_by, u.status,
                  n.share_dir, n.recipient_users, n.recipient_groups, n.created_by, n.incoming_quota_bytes
             FROM txhub_uploads u JOIN txhub_shares n ON n.id = u.share_id WHERE u.id=$1""", uid)
    if not u:
        raise HTTPException(status_code=404, detail="Upload not found")
    if u["status"] != "pending":
        raise HTTPException(status_code=409, detail=f"Upload is '{u['status']}', not pending")
    owner = (u["created_by"] or "").split("@", 1)[0] or None
    # The root promote is the authoritative folder-quota guard — it refuses (507) if this file would
    # push incoming/ past the cap, and the bytes stay in quarantine (the curator can still reject them).
    res, err = await txhub_promote(u["quarantine_path"], u["share_dir"], u["dest_rel_path"],
                                   list(u["recipient_users"] or []), list(u["recipient_groups"] or []), owner,
                                   quota_bytes=_effective_quota(u["incoming_quota_bytes"]))
    if err or not res:
        if "quota" in (err or ""):
            raise HTTPException(status_code=507, detail=f"Can't approve — {err}. Reject it or raise the share's quota.")
        code = 409 if (err or "").endswith("(add-only)") else 502
        raise HTTPException(status_code=code, detail=f"Promote failed: {err or 'unknown'}")
    await db.pg_pool.execute(
        "UPDATE txhub_uploads SET status='approved', reviewed_by=$1, reviewed_at=now() WHERE id=$2",
        user["user_id"], uid)
    await audit.record("upload.approve", category=audit.ADMIN, target=u["share_dir"],
                       target_type="share", target_id=u["share_id"],
                       detail={"file": u["dest_rel_path"], "uploaded_by": u["uploaded_by"]},
                       **audit.ctx(request, user))
    return {"status": "approved", "file": res.get("promoted", u["dest_rel_path"])}


@router.post("/action/upload/{uid}/reject")
async def reject_upload(uid: int, request: Request, comment: str = Form(""),
                        csrf_token: str = Form(...),
                        user: dict = Depends(require_role(["VCC_USER", "ZA_USER"]))):
    """Reject a pending/infected upload: discard the quarantined bytes, mark rejected. Audited."""
    if not verify_csrf(request, csrf_token):
        raise HTTPException(status_code=403, detail="CSRF check failed")
    u = await db.pg_pool.fetchrow(
        "SELECT id, share_id, quarantine_path, dest_rel_path, uploaded_by, status "
        "FROM txhub_uploads WHERE id=$1", uid)
    if not u:
        raise HTTPException(status_code=404, detail="Upload not found")
    if u["status"] not in ("pending", "infected", "error"):
        raise HTTPException(status_code=409, detail=f"Upload is '{u['status']}'")
    await txhub_quarantine_remove(u["quarantine_path"])
    await db.pg_pool.execute(
        "UPDATE txhub_uploads SET status='rejected', reviewed_by=$1, reviewed_at=now(), "
        "review_comment=$2 WHERE id=$3", user["user_id"], comment or None, uid)
    await audit.record("upload.reject", category=audit.ADMIN, target=None,
                       target_type="share", target_id=u["share_id"],
                       detail={"file": u["dest_rel_path"], "uploaded_by": u["uploaded_by"], "comment": comment},
                       **audit.ctx(request, user))
    return {"status": "rejected"}


@router.get("/api/shares")
async def shares_list(request: Request, user: dict = Depends(require_role(["VCC_USER", "ZA_USER"]))):
    # Team view: every internal VCC/ZA sees ALL active shares (not just their own), with the creator.
    rows = await db.pg_pool.fetch(
        """SELECT n.id, n.name, n.volume, n.slug, n.recipient_users, n.recipient_groups, n.recipient_orgs,
                  n.created_at, n.created_by, n.webdav_auth_mode, n.webdav_pw_scope,
                  n.https_auth_mode, n.https_pw_scope, n.access_mode, n.sftp_auth_mode,
                  n.incoming_quota_bytes,
                  (SELECT count(*)      FROM links l WHERE l.share_id = n.id AND l.status='active'
                     AND l.expires_at > now())                                    AS active_links,
                  (SELECT max(expires_at) FROM links l WHERE l.share_id = n.id AND l.status='active'
                     AND l.expires_at > now())                                    AS active_expires,
                  (SELECT count(*)      FROM links l WHERE l.share_id = n.id)      AS total_links
           FROM txhub_shares n WHERE n.status='active'
           ORDER BY n.created_at DESC LIMIT 200""")
    return {"shares": [{
        "id": r["id"], "name": r["name"], "volume": r["volume"],
        # Readable, user-facing folder path (e.g. /fz21/txhub_shares/seed-denso-b).
        "location": f"{(r['volume'] or '').rstrip('/')}/{TXHUB_SHARES_DIR}/{r['slug']}",
        "recipient_users": list(r["recipient_users"]), "recipient_groups": list(r["recipient_groups"]),
        "recipient_orgs": list(r["recipient_orgs"]),
        "active_links": r["active_links"],
        # The current publish window's expiry (when published) and whether it was ever published.
        "expires_at": r["active_expires"].isoformat() if r["active_expires"] else None,
        "ever_published": r["total_links"] > 0,
        "webdav_auth_mode": r["webdav_auth_mode"] or "sssd",
        "webdav_pw_scope": r["webdav_pw_scope"],
        "https_auth_mode": r["https_auth_mode"] or "off",
        "https_pw_scope": r["https_pw_scope"],
        "access_mode": r["access_mode"] or "ro",
        "sftp_auth_mode": r["sftp_auth_mode"] or "off",
        # Raw per-share quota (None = inherit default) + the resolved effective cap (0 = unlimited).
        "incoming_quota_bytes": r["incoming_quota_bytes"],
        "effective_quota_bytes": _effective_quota(r["incoming_quota_bytes"]),
        "created_by": (r["created_by"] or "").split("@", 1)[0],
        "created_at": r["created_at"].isoformat() if r["created_at"] else None,
    } for r in rows]}


@router.get("/api/share/{nid}")
async def share_get(nid: int, request: Request, path: str = "",
                    user: dict = Depends(require_role(["VCC_USER", "ZA_USER"]))):
    """Browse a share's contents (one level at `path`), for the edit modal's right pane. Listed SETUID
    as the share's CREATOR (who holds r-x on the dir) so any internal VCC/ZA can browse it in the team
    view. Each file is annotated from the source ledger (link_type + where it came from)."""
    n = await _active_share(nid, user)
    base   = n["share_dir"]
    target = os.path.realpath(os.path.join(base, (path or "").lstrip("/")))
    if not (target == base or target.startswith(base + os.sep)):
        raise HTTPException(status_code=403, detail="Path outside the share")
    owner_uname = (n["created_by"] or "").split("@", 1)[0] or _uname(user)
    entries, err = await nfs_list(owner_uname, target)
    led = {r["rel_path"]: r for r in await db.pg_pool.fetch(
        "SELECT rel_path, source_path, link_type, granted FROM txhub_share_files WHERE share_id=$1", nid)}
    rel = os.path.relpath(target, base)
    rel = "" if rel == "." else rel
    active_links = await db.pg_pool.fetchval(
        "SELECT count(*) FROM links WHERE share_id=$1 AND status='active' AND expires_at > now()", nid)
    files = []
    for e in (entries or []):
        er   = (rel + "/" + e["name"]).strip("/") if rel else e["name"]
        info = led.get(er)
        files.append({**e, "rel_path": er,
                      "link_type":   info["link_type"]   if info else None,
                      "source_path": info["source_path"] if info else None,
                      "granted":     bool(info["granted"]) if info else False})
    # Folder-quota context for the editor: the raw per-share value, the resolved effective cap, and —
    # for a R/W share — how many bytes are currently sitting in incoming/ (root-side, authoritative).
    eff_quota = _effective_quota(n["incoming_quota_bytes"])
    used_bytes = None
    if (n["access_mode"] or "ro") == "rw":
        used_bytes, _ = await txhub_incoming_usage(base)
    return {
        "id": n["id"], "name": n["name"], "share_dir": base, "path": rel, "volume": n["volume"],
        "recipient_users": list(n["recipient_users"]), "recipient_groups": list(n["recipient_groups"]),
        "recipient_orgs": list(n["recipient_orgs"]),
        "active_links": active_links or 0,
        "access_mode": n["access_mode"] or "ro",
        "incoming_quota_bytes": n["incoming_quota_bytes"],
        "effective_quota_bytes": eff_quota,
        "incoming_used_bytes": used_bytes,
        "files": files, "error": err,
    }


@router.post("/action/share/{nid}/precheck")
async def share_precheck(nid: int, request: Request,
                         paths: list[str] = Form(...), flatten: bool = Form(False),
                         csrf_token: str = Form(...),
                         user: dict = Depends(require_role(["VCC_USER", "ZA_USER"]))):
    """DRY-RUN the Amt-02 read-check for a staged add (no FS changes) — powers the Apply warning:
    which files can't be shared because a recipient can't read them at the source, and for whom."""
    if not verify_csrf(request, csrf_token):
        raise HTTPException(status_code=403, detail="CSRF check failed")
    n = await _active_share(nid, user)
    reals = await _resolve_sources([p for p in paths if p])
    if not reals:
        return {"total": 0, "readable": [], "unreadable": []}
    data, err = await txhub_precheck(reals, list(n["recipient_users"]), list(n["recipient_groups"]), flatten)
    if err or data is None:
        code = 502 if (err or "").startswith("lister unreachable") else 400
        raise HTTPException(status_code=code, detail=f"Pre-check failed: {err or 'unknown error'}")
    return data


@router.post("/action/share/{nid}/add")
async def share_add(nid: int, request: Request,
                        paths: list[str] = Form(...), flatten: bool = Form(False),
                        force: bool = Form(False),
                        csrf_token: str = Form(...),
                        user: dict = Depends(require_role(["VCC_USER", "ZA_USER"]))):
    if not verify_csrf(request, csrf_token):
        raise HTTPException(status_code=403, detail="CSRF check failed")
    # `force` is the AUDITED OVERRIDE — it grants recipients access they lack. VCC-only.
    if force and "VCC_USER" not in user.get("roles", []):
        raise HTTPException(status_code=403, detail="Only a VCC can override the source ACL check")
    n = await _active_share(nid, user)
    reals = await _resolve_sources([p for p in paths if p])
    if not reals:
        raise HTTPException(status_code=400, detail="No files selected")
    res, err = await txhub_add(n["share_dir"], reals,
                               list(n["recipient_users"]), list(n["recipient_groups"]),
                               owner=_uname(user), flatten=flatten, force=force)
    if err or not res:
        code = 502 if (err or "").startswith("lister unreachable") else 400
        raise HTTPException(status_code=code, detail=f"Could not add files: {err or 'unknown error'}")
    added   = res.get("added") or []            # [{rel, src, granted}]
    skipped = res.get("skipped") or []          # [{rel, src, reason}]
    granted = [a["rel"] for a in added if a.get("granted")]
    if added:                                   # record each hardlink's origin (+ whether access was granted)
        await db.pg_pool.executemany(
            "INSERT INTO txhub_share_files (share_id, rel_path, source_path, link_type, granted, added_by) "
            "VALUES ($1,$2,$3,'hardlink',$4,$5) "
            "ON CONFLICT (share_id, rel_path) DO UPDATE SET source_path=EXCLUDED.source_path, granted=EXCLUDED.granted",
            [(nid, a["rel"], a["src"], bool(a.get("granted")), _uname(user)) for a in added])
    await audit.record("share.add", category=audit.ADMIN, target=n["share_dir"],
                       target_type="share", target_id=nid,
                       detail={"added": len(added), "skipped": len(skipped), "flatten": flatten,
                               "forced": force, "granted": granted},
                       **audit.ctx(request, user))
    return {"status": "success", "added": len(added), "granted": granted,
            "skipped": [{"rel": s.get("rel"), "reason": s.get("reason")} for s in skipped]}


@router.post("/action/share/{nid}/remove")
async def share_remove(nid: int, request: Request,
                       rels: list[str] = Form(...), csrf_token: str = Form(...),
                       user: dict = Depends(require_role(["VCC_USER", "ZA_USER"]))):
    """Unlink specific items from a share (the source files survive). Prunes the source ledger for the
    removed rels (and anything under a removed subfolder)."""
    if not verify_csrf(request, csrf_token):
        raise HTTPException(status_code=403, detail="CSRF check failed")
    n = await _active_share(nid, user)
    rels = [r for r in rels if r]
    if not rels:
        raise HTTPException(status_code=400, detail="No items selected")
    data, err = await txhub_remove(n["share_dir"], rels)
    if err or data is None:
        code = 502 if (err or "").startswith("lister unreachable") else 400
        raise HTTPException(status_code=code, detail=f"Could not remove: {err or 'unknown error'}")
    removed = data.get("removed") or []
    if removed:
        await db.pg_pool.execute(
            "DELETE FROM txhub_share_files WHERE share_id=$1 AND "
            "(rel_path = ANY($2::text[]) "
            " OR EXISTS (SELECT 1 FROM unnest($2::text[]) x WHERE txhub_share_files.rel_path LIKE x || '/%'))",
            nid, removed)
    await audit.record("share.remove", category=audit.ADMIN, target=n["share_dir"],
                       target_type="share", target_id=nid, detail={"removed": removed},
                       **audit.ctx(request, user))
    return {"status": "success", "removed": removed}


async def _apply_share_groups(n, new_groups, request, user, *, new_org_ids=None):
    """Re-materialize a share's recipient GROUPS to `new_groups`: Amt-02 re-check the newly-added
    groups over the source ledger (unlink any file they can't read at origin), re-ACL the share
    DIRECTORIES only (never the hardlinked files), then persist recipient_groups on the share and its
    active links. When new_org_ids is given, also updates recipient_orgs (recipients editor); the org
    sweep passes None (orgs unchanged). Shared by share_recipients + the org sweep. Returns
    {dropped, added, removed}."""
    nid = n["id"]
    old_groups = list(n["recipient_groups"])
    add_groups = [g for g in new_groups if g not in old_groups]
    rm_groups  = [g for g in old_groups if g not in new_groups]
    owner_uname = (n["created_by"] or "").split("@", 1)[0] or _uname(user)
    dropped = []
    if add_groups:
        led = await db.pg_pool.fetch(
            "SELECT rel_path, source_path FROM txhub_share_files WHERE share_id=$1", nid)
        if not led:
            # No ledger: safe only if the share is genuinely empty. If it has content but predates the
            # ledger, we can't re-verify origins — refuse the add.
            entries, _e = await nfs_list(owner_uname, n["share_dir"])
            if entries:
                raise HTTPException(status_code=409,
                    detail="This share predates change tracking; adding recipients isn't supported — recreate it.")
        else:
            data, err = await txhub_precheck([r["source_path"] for r in led], [], add_groups, False)
            if err or data is None:
                code = 502 if (err or "").startswith("lister unreachable") else 400
                raise HTTPException(status_code=code, detail=f"Recipient re-check failed: {err or 'unknown error'}")
            unread = {u["src"] for u in (data.get("unreadable") or [])}
            drop_rels = [r["rel_path"] for r in led if r["source_path"] in unread]
            if drop_rels:
                rmres, _rerr = await txhub_remove(n["share_dir"], drop_rels)
                removed = (rmres or {}).get("removed") or []
                if removed:
                    await db.pg_pool.execute(
                        "DELETE FROM txhub_share_files WHERE share_id=$1 AND rel_path = ANY($2::text[])",
                        nid, removed)
                    dropped = removed
    ok, err = await txhub_setacl(n["share_dir"], [], new_groups, owner=owner_uname, remove_groups=rm_groups)
    if not ok:
        code = 502 if (err or "").startswith("lister unreachable") else 400
        raise HTTPException(status_code=code, detail=f"Could not update access: {err or 'unknown error'}")
    if new_org_ids is not None:
        await db.pg_pool.execute(
            "UPDATE txhub_shares SET recipient_groups=$1, recipient_orgs=$2, recipient_users='{}' WHERE id=$3",
            new_groups, new_org_ids, nid)
    else:
        await db.pg_pool.execute("UPDATE txhub_shares SET recipient_groups=$1 WHERE id=$2", new_groups, nid)
    await db.pg_pool.execute(
        "UPDATE links SET recipient_groups=$1 WHERE share_id=$2 AND status='active'", new_groups, nid)
    return {"dropped": dropped, "added": add_groups, "removed": rm_groups}


@router.post("/action/share/{nid}/recipients")
async def share_recipients(nid: int, request: Request,
                           recipient_orgs: str = Form(""),
                           csrf_token: str = Form(...),
                           user: dict = Depends(require_role(["VCC_USER", "ZA_USER"]))):
    """Edit which ORGANISATIONS a share is handed to. Recipient groups are re-derived from the orgs;
    adding groups re-runs the Amt-02 read-check (dropping files the new members can't read at origin),
    and the ACL is recomputed on the share DIRECTORIES only, never the hardlinked files."""
    if not verify_csrf(request, csrf_token):
        raise HTTPException(status_code=403, detail="CSRF check failed")
    n = await _active_share(nid, user)
    org_ids = _parse_org_ids(recipient_orgs)
    if not org_ids:
        raise HTTPException(status_code=400, detail="A share needs at least one organisation")
    new_groups = await _org_groups(org_ids)
    res = await _apply_share_groups(n, new_groups, request, user, new_org_ids=org_ids)
    await audit.record("share.recipients", category=audit.ADMIN, target=n["share_dir"],
                       target_type="share", target_id=nid,
                       detail={"orgs": org_ids, "added": res["added"], "removed": res["removed"],
                               "dropped": res["dropped"]}, **audit.ctx(request, user))
    return {"status": "success", "recipient_orgs": org_ids, "recipient_groups": new_groups,
            "dropped": res["dropped"]}


@router.post("/action/share/{nid}/send")
async def share_send(nid: int, request: Request,
                          link_type: str = Form("https"), ttl_h: int = Form(168),
                          csrf_token: str = Form(...),
                          user: dict = Depends(require_role(["VCC_USER", "ZA_USER"]))):
    if not verify_csrf(request, csrf_token):
        raise HTTPException(status_code=403, detail="CSRF check failed")
    n = await _active_share(nid, user)
    if not (1 <= ttl_h <= 8760):
        raise HTTPException(status_code=400, detail="TTL must be 1-8760 hours")
    dm_token   = secrets.token_urlsafe(48)
    expires_at = now_utc() + timedelta(hours=ttl_h)
    role       = "VCC_USER" if "VCC_USER" in user["roles"] else "ZA_USER"
    # A share is portal-discovered + browsed authenticated (setuid as the caller);
    # no copyable bearer URL. Recipients come from the share (single source of truth).
    link_id = await db.pg_pool.fetchval(
        """INSERT INTO links
             (link_type, created_by, created_by_role, recipient, recipient_users, recipient_groups,
              file_path, file_path_hash, expires_at, dm_token, txhub_backed, share_dir, share_id)
           VALUES ('https',$1,$2,NULL,$3,$4,$5,$6,$7,$8,true,$9,$10) RETURNING id""",
        user["user_id"], role, list(n["recipient_users"]), list(n["recipient_groups"]),
        n["share_dir"], file_path_hash(n["share_dir"]), expires_at, dm_token,
        n["share_dir"], nid)
    await audit.record("share.send", category=audit.ADMIN, target=n["share_dir"],
                       target_type="link", target_id=link_id, detail={"share_id": nid, "ttl_h": ttl_h},
                       **audit.ctx(request, user))
    return {"status": "success", "link_id": str(link_id), "token": dm_token,
            "expires_at": expires_at.isoformat()}


@router.post("/action/share/{nid}/unpublish")
async def share_unpublish(nid: int, request: Request, csrf_token: str = Form(...),
                          user: dict = Depends(require_role(["VCC_USER", "ZA_USER"]))):
    """Pull a published share back to Draft. Revokes its active publish links so recipients
    lose access *immediately* — the portal listing, HTTPS download/archive, and both WebDAV
    paths all gate on links.status='active'. Unlike delete, the share record and its hardlinks
    are left intact, so the same share can simply be re-published later. Nothing is reaped."""
    if not verify_csrf(request, csrf_token):
        raise HTTPException(status_code=403, detail="CSRF check failed")
    n = await _active_share(nid, user)
    tag = await db.pg_pool.execute(
        "UPDATE links SET status='revoked', revoked_at=$1, revoked_by=$2 "
        "WHERE share_id=$3 AND status='active'", now_utc(), user["user_id"], nid)
    revoked = int(tag.rsplit(" ", 1)[-1]) if tag and tag.startswith("UPDATE") else 0
    await audit.record("share.unpublish", category=audit.ADMIN, target=n["share_dir"],
                       target_type="share", target_id=nid, detail={"revoked_links": revoked},
                       **audit.ctx(request, user))
    return JSONResponse({"status": "unpublished", "revoked_links": revoked})


@router.post("/action/share/{nid}/delete")
async def share_delete(nid: int, request: Request, csrf_token: str = Form(...),
                           user: dict = Depends(require_role(["VCC_USER", "ZA_USER"]))):
    if not verify_csrf(request, csrf_token):
        raise HTTPException(status_code=403, detail="CSRF check failed")
    n = await _active_share(nid, user)
    async with db.pg_pool.acquire() as conn, conn.transaction():
        await conn.execute("UPDATE txhub_shares SET status='deleted' WHERE id=$1", nid)
        await conn.execute("UPDATE links SET status='revoked', revoked_at=$1, revoked_by=$2 "
                           "WHERE share_id=$3 AND status='active'", now_utc(), user["user_id"], nid)
        await audit.record("share.delete", category=audit.ADMIN, target=n["share_dir"],
                           target_type="share", target_id=nid, conn=conn, **audit.ctx(request, user))
    # Reap the hardlinks outside the txn (idempotent; the sweep is the backstop).
    ok, err = await txhub_reap(n["share_dir"])
    if ok:
        await db.pg_pool.execute("UPDATE txhub_shares SET reaped_at=$1 WHERE id=$2", now_utc(), nid)
    else:
        log.warning("share_reap_failed", nid=nid, error=err)
    return JSONResponse({"status": "deleted"})
