"""
app/audit.py — the immutable audit trail (DOC-211 v1.0 §3.3/§3.8).

Every auth / transfer / admin action and every denial is recorded as one
append-only row in `audit_events` AND mirrored to the structlog stream (the
SIEM/ArcSight feed). Writes are FAIL-CLOSED: if the DB insert fails, record()
re-raises so the calling action is aborted/rolled back — we never perform an
audited action we could not record. Pass an open asyncpg `conn` to write the
row inside the action's own transaction (atomic with the state change).
"""
import json

from app import db
from app import metrics
from app.auth.session import get_source
from app.logging_conf import log

# categories (HLD groups: auth / access / transfer / admin)
AUTH = "auth"
ACCESS = "access"
TRANSFER = "transfer"
ADMIN = "admin"

_INSERT = (
    "INSERT INTO audit_events "
    "(event_type, category, outcome, actor, actor_roles, source, ip, "
    " target, target_type, target_id, detail) "
    "VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb)"
)


def client_ip(request) -> str | None:
    """Real client IP. The frontends set X-Forwarded-For / X-Real-IP, so trust
    the first XFF hop, then X-Real-IP, then the direct peer."""
    xff = request.headers.get("x-forwarded-for")
    if xff:
        return xff.split(",")[0].strip()
    return request.headers.get("x-real-ip") or (request.client.host if request.client else None)


def ctx(request, user: dict) -> dict:
    """Actor context (actor/actor_roles/source/ip) from a session handler.
    Splat into record(): `await audit.record(..., **audit.ctx(request, user))`."""
    return {
        "actor":       user.get("user_id"),
        "actor_roles": user.get("roles", []),
        "source":      get_source(request),
        "ip":          client_ip(request),
    }


async def record(event_type: str, *, category: str, outcome: str = "success",
                 actor=None, actor_roles=None, source=None, ip=None,
                 target=None, target_type=None, target_id=None, detail=None,
                 conn=None) -> None:
    """Append one audit row and mirror it to the log stream.

    FAIL-CLOSED: re-raises on any DB error so the caller's action aborts. Pass
    `conn` to write the row inside the action's transaction (atomic with the
    state change); omit it to write via the shared pool.
    """
    payload = detail or {}
    args = (event_type, category, outcome, actor, list(actor_roles or []),
            source, ip, target, target_type, target_id, json.dumps(payload))
    try:
        if conn is not None:
            await conn.execute(_INSERT, *args)
        else:
            async with db.pg_pool.acquire() as c:
                await c.execute(_INSERT, *args)
    except Exception as e:
        log.error("audit_write_failed", event_type=event_type, outcome=outcome, error=str(e))
        raise
    # Metrics derive from the durable audit trail: count only after a successful
    # write, so fex_audit_events_total matches the rows in audit_events.
    metrics.audit_events_total.labels(event_type, category, outcome, source or "-").inc()
    log.info("audit", event_type=event_type, category=category, outcome=outcome,
             actor=actor, source=source, ip=ip, target=target,
             target_type=target_type, target_id=target_id, detail=payload)
