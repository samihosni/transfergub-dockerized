"""Organisations: named, flat bundles of directory groups. A VCC curator manages orgs; shares
target orgs (txhub_shares.recipient_orgs) instead of raw groups/users. A share's recipient_groups
column is the DERIVED union of its orgs' groups (materialized by the app), so the setuid broker and
every recipiency check stay unchanged. Editing an org's group set re-materializes + re-ACLs every
active share targeting it (see _sweep_org, wired in Phase C)."""
import re

from fastapi import APIRouter, Request, Depends, HTTPException, Form

from app import db, audit
from app.auth.session import require_role, verify_csrf
from app.logging_conf import log
from app.lister import lister_principals
from app.routes.links import _parse_groups

router = APIRouter()


def _uname(user: dict) -> str:
    return (user.get("user_id", "").split("@", 1)[0] or "")


def _slugify(name: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", (name or "").lower()).strip("-")
    return s[:48] or "org"


async def _unique_org_slug(name: str) -> str:
    base = _slugify(name)
    slug, i = base, 1
    while await db.pg_pool.fetchval("SELECT 1 FROM organizations WHERE slug=$1", slug):
        i += 1
        slug = f"{base}-{i}"
    return slug


async def _org_groups(org_ids) -> list:
    """The sorted, de-duplicated union of group CNs across the given organisations. The SINGLE place
    org -> groups resolution happens; share writers and the org sweep both call this."""
    if not org_ids:
        return []
    rows = await db.pg_pool.fetch(
        "SELECT DISTINCT group_cn FROM organization_groups "
        "WHERE org_id = ANY($1::bigint[]) ORDER BY group_cn", list(org_ids))
    return [r["group_cn"] for r in rows]


@router.get("/api/orgs")
async def list_orgs(request: Request, user: dict = Depends(require_role(["VCC_USER", "ZA_USER"]))):
    """Every organisation with its member groups + how many active shares target it. Read access is
    VCC+ZA (ZA must see orgs to assign them on shares); management (below) is VCC-only."""
    orgs = await db.pg_pool.fetch(
        "SELECT id, slug, name, created_by, created_at FROM organizations ORDER BY name")
    grows = await db.pg_pool.fetch(
        "SELECT org_id, group_cn FROM organization_groups ORDER BY group_cn")
    counts = await db.pg_pool.fetch(
        "SELECT o.id, count(s.id) AS n FROM organizations o "
        "LEFT JOIN txhub_shares s ON s.status='active' AND o.id = ANY(s.recipient_orgs) "
        "GROUP BY o.id")
    by_org: dict = {}
    for g in grows:
        by_org.setdefault(g["org_id"], []).append(g["group_cn"])
    cnt = {c["id"]: c["n"] for c in counts}
    # Distinct people reached by each org = union of its groups' directory members (same NSS expansion
    # the setuid serve + /api/principals use). Best-effort: 0 if the lister is unreachable.
    data, _err = await lister_principals()
    gmembers = {g["name"]: set(m.lower() for m in (g.get("members") or []))
                for g in ((data or {}).get("groups") or [])}
    return {"orgs": [{
        "id": o["id"], "slug": o["slug"], "name": o["name"],
        "groups": by_org.get(o["id"], []),
        "share_count": cnt.get(o["id"], 0),
        "people": len(set().union(*[gmembers.get(g, set()) for g in by_org.get(o["id"], [])]))
                  if by_org.get(o["id"]) else 0,
    } for o in orgs]}


@router.post("/action/org/new")
async def create_org(request: Request, name: str = Form(...), groups: str = Form(""),
                     csrf_token: str = Form(...),
                     user: dict = Depends(require_role(["VCC_USER"]))):
    """Create an organisation (VCC-only), optionally seeding its member groups."""
    if not verify_csrf(request, csrf_token):
        raise HTTPException(status_code=403, detail="CSRF check failed")
    nm = (name or "").strip()
    if not nm:
        raise HTTPException(status_code=400, detail="A name is required")
    slug = await _unique_org_slug(nm)
    oid = await db.pg_pool.fetchval(
        "INSERT INTO organizations (slug, name, created_by) VALUES ($1,$2,$3) RETURNING id",
        slug, nm, _uname(user))
    grps = _parse_groups(groups)
    if grps:
        await db.pg_pool.execute(
            "INSERT INTO organization_groups (org_id, group_cn) "
            "SELECT $1, unnest($2::text[]) ON CONFLICT DO NOTHING", oid, grps)
    await audit.record("org.create", category=audit.ADMIN, target=nm, target_type="org",
                       target_id=oid, detail={"groups": grps}, **audit.ctx(request, user))
    return {"status": "success", "id": oid, "slug": slug}


@router.post("/action/org/{oid}/groups")
async def set_org_groups(oid: int, request: Request, groups: str = Form(""),
                         csrf_token: str = Form(...),
                         user: dict = Depends(require_role(["VCC_USER"]))):
    """Replace an organisation's member groups. Dynamically re-applies ACLs + re-runs the Amt-02
    readability check across every active share targeting this org (see _sweep_org)."""
    if not verify_csrf(request, csrf_token):
        raise HTTPException(status_code=403, detail="CSRF check failed")
    org = await db.pg_pool.fetchrow("SELECT id, name FROM organizations WHERE id=$1", oid)
    if not org:
        raise HTTPException(status_code=404, detail="Organisation not found")
    old = set(await _org_groups([oid]))
    new = set(_parse_groups(groups))
    async with db.pg_pool.acquire() as conn:
        async with conn.transaction():
            await conn.execute("DELETE FROM organization_groups WHERE org_id=$1", oid)
            if new:
                await conn.execute(
                    "INSERT INTO organization_groups (org_id, group_cn) "
                    "SELECT $1, unnest($2::text[]) ON CONFLICT DO NOTHING", oid, sorted(new))
    swept = await _sweep_org(oid, request, user)
    await audit.record("org.groups", category=audit.ADMIN, target=org["name"], target_type="org",
                       target_id=oid,
                       detail={"added": sorted(new - old), "removed": sorted(old - new),
                               "shares_swept": swept.get("shares", 0)},
                       **audit.ctx(request, user))
    return {"status": "success", "groups": sorted(new), **swept}


@router.post("/action/org/{oid}/delete")
async def delete_org(oid: int, request: Request, csrf_token: str = Form(...),
                     user: dict = Depends(require_role(["VCC_USER"]))):
    """Delete an organisation (VCC-only). Refused while any active share still targets it."""
    if not verify_csrf(request, csrf_token):
        raise HTTPException(status_code=403, detail="CSRF check failed")
    org = await db.pg_pool.fetchrow("SELECT id, name FROM organizations WHERE id=$1", oid)
    if not org:
        raise HTTPException(status_code=404, detail="Organisation not found")
    inuse = await db.pg_pool.fetchval(
        "SELECT count(*) FROM txhub_shares WHERE status='active' AND $1 = ANY(recipient_orgs)", oid)
    if inuse:
        raise HTTPException(status_code=409,
                            detail=f"{inuse} active share(s) still target this organisation")
    await db.pg_pool.execute("DELETE FROM organizations WHERE id=$1", oid)   # cascade drops groups
    await audit.record("org.delete", category=audit.ADMIN, target=org["name"], target_type="org",
                       target_id=oid, **audit.ctx(request, user))
    return {"status": "success"}


async def _sweep_org(oid: int, request, user) -> dict:
    """Re-materialize + re-ACL every ACTIVE share targeting org `oid` after its group set changed.
    For each such share the derived recipient_groups is recomputed as the union across ALL its orgs
    (this org's new set + any co-targeted orgs); the share's directory ACL and published links are
    updated, and the Amt-02 read-check re-runs on any newly-added group — dropping files a new member
    can't read at the source. Reuses the exact per-share path as the recipients editor.

    A share whose re-ACL fails (broker down, or a pre-ledger share with content) is skipped and logged
    rather than aborting the whole org edit — its cache re-materializes on the next successful sweep."""
    from app.routes.shares import _apply_share_groups   # lazy: avoids a shares<->orgs import cycle
    shares = await db.pg_pool.fetch(
        "SELECT * FROM txhub_shares WHERE status='active' AND $1 = ANY(recipient_orgs)", oid)
    swept, dropped = 0, []
    for n in shares:
        new_groups = await _org_groups(list(n["recipient_orgs"]))
        try:
            res = await _apply_share_groups(n, new_groups, request, user)
        except Exception as e:
            detail = getattr(e, "detail", str(e))
            log.warning("org_sweep_share_failed", org_id=oid, share_id=n["id"], detail=str(detail))
            continue
        swept += 1
        dropped.extend(f"{n['id']}:{r}" for r in res.get("dropped", []))
        if res["added"] or res["removed"] or res["dropped"]:
            await audit.record("share.recipients", category=audit.ADMIN, target=n["share_dir"],
                               target_type="share", target_id=n["id"],
                               detail={"via_org": oid, "added": res["added"], "removed": res["removed"],
                                       "dropped": res["dropped"]}, **audit.ctx(request, user))
    return {"shares": swept, "dropped": dropped}
