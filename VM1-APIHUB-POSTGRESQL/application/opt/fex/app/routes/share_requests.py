"""Share change-requests: a 3P recipient asks the VCC team to create or change a share
(add/remove hardlinks, change recipients, extend TTL, enable uploads) as a single bundled
change-set. Nothing auto-applies — a VCC reviews each request and applies it through the normal
share tools (so the Amt-02 ACL pre-check still runs). Replaces the old per-file request flow."""
import json

from fastapi import APIRouter, Request, Depends, HTTPException, Form
from fastapi.responses import JSONResponse

from app import db, audit
from app.auth.session import require_role, verify_csrf
from app.config import SHARE_REQUESTS_ENABLED

router = APIRouter()


def require_share_requests():
    """Feature gate: the partner change-request + VCC approval flow can be disabled via
    FEX_SHARE_REQUESTS_ENABLED without removing it. Refuses every endpoint when off."""
    if not SHARE_REQUESTS_ENABLED:
        raise HTTPException(status_code=403, detail="Share change-requests are disabled")

# Recognised change keys in a request payload (at least one must carry content).
_CHANGE_KEYS = ("new_share", "add_files", "remove_files", "recipients", "extend", "enable_uploads")


def _uname(user: dict) -> str:
    return (user.get("user_id", "").split("@", 1)[0] or "").strip().lower()


def _count(x) -> int:
    """Length for a list, else 1/0 for truthiness (add_files is a picked-item list)."""
    return len(x) if isinstance(x, list) else (1 if x else 0)


def _has_changes(p: dict) -> bool:
    """True if the payload carries at least one meaningful change."""
    if p.get("add_files"):
        return True
    if p.get("remove_files"):
        return True
    r = p.get("recipients") or {}
    if any(r.get(k) for k in ("add_users", "remove_users", "add_groups", "remove_groups")):
        return True
    if (p.get("extend") or {}).get("ttl_h"):
        return True
    if p.get("enable_uploads"):
        return True
    if (p.get("new_share") or {}).get("name"):
        return True
    return False


def _summary(kind: str, p: dict) -> dict:
    """A compact, display-friendly summary of the change-set (also stored for the queue)."""
    r = p.get("recipients") or {}
    return {
        "new_share":      bool((p.get("new_share") or {}).get("name")) if kind == "new" else False,
        "add_files":      _count(p.get("add_files")),
        "remove_files":   len(p.get("remove_files") or []),
        "add_recipients": len(r.get("add_users") or []) + len(r.get("add_groups") or []),
        "rm_recipients":  len(r.get("remove_users") or []) + len(r.get("remove_groups") or []),
        "extend_h":       (p.get("extend") or {}).get("ttl_h"),
        "enable_uploads": bool(p.get("enable_uploads")),
    }


@router.post("/action/share-request")
async def submit_share_request(
    request: Request,
    target_kind: str = Form(...),          # 'new' | 'existing'
    payload: str = Form(...),              # JSON change-set
    justification: str = Form(...),
    share_id: str = Form(""),              # required when target_kind='existing'
    csrf_token: str = Form(...),
    user: dict = Depends(require_role(["3P_USER"])),
    _srq: None = Depends(require_share_requests),
):
    """A 3P submits a bundled change-request (new share, or changes to a share they hold)."""
    if not verify_csrf(request, csrf_token):
        raise HTTPException(status_code=403, detail="CSRF check failed")
    kind = (target_kind or "").strip().lower()
    if kind not in ("new", "existing"):
        raise HTTPException(status_code=400, detail="target_kind must be 'new' or 'existing'")
    if not (justification or "").strip():
        raise HTTPException(status_code=400, detail="A justification is required")
    try:
        p = json.loads(payload or "{}")
        if not isinstance(p, dict):
            raise ValueError
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid change-set")
    if not _has_changes(p):
        raise HTTPException(status_code=400, detail="Add at least one change to the request")

    uname   = _uname(user)
    ugroups = list(user.get("groups") or [])
    target_id = None
    target_name = None

    if kind == "existing":
        try:
            target_id = int(share_id)
        except (TypeError, ValueError):
            raise HTTPException(status_code=400, detail="Pick a share to change")
        row = await db.pg_pool.fetchrow(
            "SELECT id, name, recipient_users, recipient_groups, status FROM txhub_shares WHERE id=$1", target_id)
        if not row or row["status"] != "active":
            raise HTTPException(status_code=404, detail="Share not found")
        # The requester must be a recipient of the share they want changed.
        r_users  = {u.lower() for u in (row["recipient_users"] or [])}
        r_groups = set(row["recipient_groups"] or [])
        if uname not in r_users and not (set(ugroups) & r_groups):
            raise HTTPException(status_code=403, detail="This share is not shared with you")
        target_name = row["name"]
    else:
        target_name = ((p.get("new_share") or {}).get("name") or "").strip() or "New share"

    rid = await db.pg_pool.fetchval(
        """INSERT INTO txhub_share_requests
               (requester, requester_groups, target_kind, target_share_id, target_share_name,
                payload, justification)
           VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id""",
        uname, ugroups, kind, target_id, target_name, json.dumps(p), justification.strip())

    await audit.record("share_request.create", category=audit.ADMIN, target=target_name,
                       target_type="share", target_id=target_id,
                       detail={"kind": kind, "summary": _summary(kind, p)},
                       **audit.ctx(request, user))
    return {"status": "success", "id": rid}


@router.get("/api/my-share-requests")
async def my_share_requests(request: Request, user: dict = Depends(require_role(["3P_USER"])),
                            _srq: None = Depends(require_share_requests)):
    """The requester's own share-requests (pending/approved/denied), newest first."""
    uname = _uname(user)
    rows = await db.pg_pool.fetch(
        """SELECT id, target_kind, target_share_id, target_share_name, payload, justification,
                  status, reviewed_by, review_comment, created_at, reviewed_at
             FROM txhub_share_requests WHERE lower(requester)=$1
            ORDER BY created_at DESC LIMIT 100""", uname)
    return {"requests": [_row_out(r, for_reviewer=False) for r in rows]}


@router.get("/api/share-requests")
async def list_share_requests(request: Request,
                              user: dict = Depends(require_role(["VCC_USER", "ZA_USER"])),
                              _srq: None = Depends(require_share_requests)):
    """The internal review queue: pending first, then recently resolved."""
    rows = await db.pg_pool.fetch(
        """SELECT id, requester, requester_groups, target_kind, target_share_id, target_share_name,
                  payload, justification, status, reviewed_by, review_comment, created_at, reviewed_at
             FROM txhub_share_requests
            ORDER BY (status='pending') DESC, created_at DESC LIMIT 200""")
    return {"requests": [_row_out(r, for_reviewer=True) for r in rows]}


@router.post("/action/share-request/{rid}/resolve")
async def resolve_share_request(
    rid: int, request: Request,
    outcome: str = Form(...),              # 'approved' | 'denied'
    comment: str = Form(""),
    csrf_token: str = Form(...),
    user: dict = Depends(require_role(["VCC_USER", "ZA_USER"])),
    _srq: None = Depends(require_share_requests),
):
    """Record the outcome after the VCC has reviewed (and, if approving, applied) the request via the
    normal share tools. This does NOT itself mutate the share — application is deliberate and manual."""
    if not verify_csrf(request, csrf_token):
        raise HTTPException(status_code=403, detail="CSRF check failed")
    o = (outcome or "").strip().lower()
    if o not in ("approved", "denied"):
        raise HTTPException(status_code=400, detail="outcome must be 'approved' or 'denied'")
    row = await db.pg_pool.fetchrow(
        "SELECT id, status, target_share_name, target_share_id, requester FROM txhub_share_requests WHERE id=$1", rid)
    if not row:
        raise HTTPException(status_code=404, detail="Request not found")
    if row["status"] != "pending":
        raise HTTPException(status_code=409, detail=f"Request is already '{row['status']}'")
    await db.pg_pool.execute(
        "UPDATE txhub_share_requests SET status=$1, reviewed_by=$2, reviewed_at=now(), review_comment=$3 WHERE id=$4",
        o, user["user_id"], comment or None, rid)
    await audit.record(f"share_request.{o}", category=audit.ADMIN, target=row["target_share_name"],
                       target_type="share", target_id=row["target_share_id"],
                       detail={"requester": row["requester"], "comment": comment},
                       **audit.ctx(request, user))
    return {"status": o}


def _row_out(r, for_reviewer: bool) -> dict:
    try:
        payload = r["payload"] if isinstance(r["payload"], dict) else json.loads(r["payload"] or "{}")
    except (ValueError, TypeError):
        payload = {}
    out = {
        "id": r["id"],
        "target_kind": r["target_kind"],
        "target_share_id": r["target_share_id"],
        "target_share_name": r["target_share_name"],
        "payload": payload,
        "summary": _summary(r["target_kind"], payload),
        "justification": r["justification"],
        "status": r["status"],
        "review_comment": r["review_comment"],
        "created_at": r["created_at"].isoformat() if r["created_at"] else None,
        "reviewed_at": r["reviewed_at"].isoformat() if r["reviewed_at"] else None,
    }
    if for_reviewer:
        out["requester"] = r["requester"]
        out["requester_groups"] = list(r["requester_groups"] or [])
    else:
        out["reviewed_by"] = (r["reviewed_by"] or "").split("@", 1)[0] if r["reviewed_by"] else None
    return out
