"""
app/routes/activity.py — the VCC/admin Activity view over the audit trail.

Read-only queries + export against the append-only audit_events table. VCC-only
(surfaced on the internal portal); 3P users never see it. Enforcement is the
require_role gate here; the frontend only hides the tab.
"""
import csv
import io
import json

from fastapi import APIRouter, Request, Depends
from fastapi.responses import JSONResponse, StreamingResponse

from app import db
from app.auth.session import require_role, require_session

router = APIRouter()

_MAX_LIMIT = 500
_EXPORT_CAP = 100_000
_ALLOWED_CATEGORY = {"auth", "access", "transfer", "admin"}
_ALLOWED_OUTCOME = {"success", "denied", "error"}
_COLS = ["id", "ts", "event_type", "category", "outcome", "actor", "actor_roles",
         "source", "ip", "target", "target_type", "target_id", "detail"]


def _filters(qp):
    """Build a parameterized WHERE clause + args from query params (shared by
    list + export). Placeholders are numbered by position in `args`."""
    where, args = [], []

    def add(clause: str, val):
        args.append(val)
        where.append(clause.format(n=len(args)))

    if (v := (qp.get("event_type") or "").strip()):
        add("event_type = ${n}", v)
    if (v := (qp.get("category") or "").strip()) in _ALLOWED_CATEGORY:
        add("category = ${n}", v)
    if (v := (qp.get("outcome") or "").strip()) in _ALLOWED_OUTCOME:
        add("outcome = ${n}", v)
    if (v := (qp.get("actor") or "").strip()):
        add("actor ILIKE ${n}", f"%{v}%")
    if (v := (qp.get("target") or "").strip()):
        add("target ILIKE ${n}", f"%{v}%")
    if (v := (qp.get("from") or "").strip()):
        add("ts >= ${n}::timestamptz", v)
    if (v := (qp.get("to") or "").strip()):
        add("ts <= ${n}::timestamptz", v)
    sql = (" WHERE " + " AND ".join(where)) if where else ""
    return sql, args


def _row(r) -> dict:
    detail = r["detail"]
    if isinstance(detail, str):        # asyncpg returns jsonb as text (no codec set)
        try:
            detail = json.loads(detail)
        except ValueError:
            detail = {}
    return {
        "id":          r["id"],
        "ts":          r["ts"].isoformat() if r["ts"] else None,
        "event_type":  r["event_type"],
        "category":    r["category"],
        "outcome":     r["outcome"],
        "actor":       r["actor"],
        "actor_roles": list(r["actor_roles"] or []),
        "source":      r["source"],
        "ip":          r["ip"],
        "target":      r["target"],
        "target_type": r["target_type"],
        "target_id":   r["target_id"],
        "detail":      detail,
    }


@router.get("/api/activity")
async def list_activity(request: Request, user: dict = Depends(require_role(["VCC_USER"]))):
    qp = request.query_params
    try:
        limit = min(max(int(qp.get("limit", 100)), 1), _MAX_LIMIT)
    except ValueError:
        limit = 100
    try:
        offset = max(int(qp.get("offset", 0)), 0)
    except ValueError:
        offset = 0
    where, args = _filters(qp)
    sql = (f"SELECT * FROM audit_events{where} "
           f"ORDER BY ts DESC, id DESC LIMIT ${len(args)+1} OFFSET ${len(args)+2}")
    async with db.pg_pool.acquire() as conn:
        rows = await conn.fetch(sql, *args, limit, offset)
        total = await conn.fetchval(f"SELECT count(*) FROM audit_events{where}", *args)
    return JSONResponse({"events": [_row(r) for r in rows], "total": total,
                         "limit": limit, "offset": offset})


@router.get("/api/my-activity")
async def list_my_activity(request: Request, user: dict = Depends(require_session)):
    """A user's OWN audit trail — self-service transparency for any signed-in user
    (incl. 3P, who are barred from the full /api/activity view). SECURITY: the
    scope is `actor = the session's user_id`, set server-side from the session and
    NEVER from a client parameter, so a caller can only ever see their own events.
    Returns a reduced field set (no other actors, roles, or internal detail blob)."""
    try:
        limit = min(max(int(request.query_params.get("limit", 200)), 1), _MAX_LIMIT)
    except ValueError:
        limit = 200
    async with db.pg_pool.acquire() as conn:
        rows = await conn.fetch(
            "SELECT ts, event_type, category, outcome, target, target_type, ip "
            "FROM audit_events WHERE actor = $1 ORDER BY ts DESC, id DESC LIMIT $2",
            user["user_id"], limit,
        )
    events = [{
        "ts":          r["ts"].isoformat() if r["ts"] else None,
        "event_type":  r["event_type"],
        "category":    r["category"],
        "outcome":     r["outcome"],
        "target":      r["target"],
        "target_type": r["target_type"],
        "ip":          r["ip"],
    } for r in rows]
    return JSONResponse({"events": events})


@router.get("/action/activity/export")
async def export_activity(request: Request, user: dict = Depends(require_role(["VCC_USER"]))):
    qp = request.query_params
    fmt = (qp.get("format") or "csv").strip().lower()
    where, args = _filters(qp)
    sql = f"SELECT * FROM audit_events{where} ORDER BY ts DESC, id DESC LIMIT {_EXPORT_CAP}"
    async with db.pg_pool.acquire() as conn:
        rows = await conn.fetch(sql, *args)
    data = [_row(r) for r in rows]

    if fmt == "json":
        return JSONResponse(data, headers={"Content-Disposition": 'attachment; filename="audit.json"'})

    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(_COLS)
    for d in data:
        w.writerow([d["id"], d["ts"], d["event_type"], d["category"], d["outcome"], d["actor"],
                    ",".join(d["actor_roles"]), d["source"], d["ip"], d["target"],
                    d["target_type"], d["target_id"], json.dumps(d["detail"])])
    return StreamingResponse(iter([buf.getvalue()]), media_type="text/csv",
                             headers={"Content-Disposition": 'attachment; filename="audit.csv"'})
