#!/usr/bin/env python3



"""



FEX API Hub - main.py



Node: apihub.odendemo.data (10.202.148.184)



Port: 8443 (HTTP, no certs for now)







Endpoints:



  POST /action/login           - AD LDAP auth, creates session



  POST /action/logout          - destroys session



  GET  /api/files              - list user's files (StarFish — pending)



  POST /action/link/new        - generate presigned download link (VCC/ZA only)



  POST /action/link/revoke     - revoke a link (VCC/ZA only)



  GET  /api/links              - list user's links



  POST /action/request/new     - request access to a file (3P only)



  GET  /api/requests           - list requests (3P sees own, VCC sees all pending)



  POST /action/request/approve - approve a 3P request (VCC only)



  POST /action/request/deny    - deny a 3P request (VCC only)



  POST /action/upload/init     - init an upload session, returns upload token



  GET  /internal/verify-upload - called by datamover nginx auth_request



  POST /internal/receive-upload- called by datamover nginx to write file to Lustre



  GET  /health                 - health check



"""



import asyncio
import os
import time



from fastapi import FastAPI, Request

from fastapi.responses import JSONResponse, RedirectResponse

from fastapi.templating import Jinja2Templates

from starlette.middleware.sessions import SessionMiddleware



from app import db

from app.logging_conf import log

from app.routes import auth_routes, files, links, upload, internal, health, activity, shares, share_requests, orgs
from app import audit
from app import metrics
from app.auth.session import read_session, get_source

from app.config import SESSION_MIDDLEWARE_SECRET



# ---------------------------------------------------------------------------

# App + Templates

# ---------------------------------------------------------------------------





app = FastAPI(title="FEX API Hub", docs_url=None, redoc_url=None)



# https_only=True → the session cookie carries the Secure attribute (never sent over cleartext HTTP).
# The portals are HTTPS-only behind the frontend/datamover TLS edges (Finding 4a).
app.add_middleware(SessionMiddleware, secret_key=SESSION_MIDDLEWARE_SECRET, https_only=True)



@app.middleware("http")



async def timeout_middleware(request: Request, call_next):



    try:



        return await asyncio.wait_for(call_next(request), timeout=300.0)  # 5min for uploads



    except asyncio.TimeoutError:



        return JSONResponse(status_code=504, content={"error": "Request Timeout"})


# Registered after timeout_middleware, so it is the OUTERMOST layer: it times the
# whole request (including a 504) and reads the matched route TEMPLATE, which
# routing has populated by the time call_next returns.
@app.middleware("http")
async def metrics_middleware(request: Request, call_next):
    start = time.perf_counter()
    status = 500
    try:
        response = await call_next(request)
        status = response.status_code
        return response
    finally:
        route = metrics.http_route(request)
        metrics.http_requests_total.labels(route, request.method, str(status)).inc()
        metrics.http_request_duration_seconds.labels(route, request.method).observe(
            time.perf_counter() - start
        )


templates = Jinja2Templates(directory="/opt/fex/app/templates")





# ---------------------------------------------------------------------------

# Startup / shutdown (delegates to app.db)

# ---------------------------------------------------------------------------





@app.on_event("startup")



async def startup():



    await db.startup()

    global _txhub_reaper_task
    _txhub_reaper_task = asyncio.create_task(_txhub_reaper())





@app.on_event("shutdown")



async def shutdown():



    if _txhub_reaper_task:
        _txhub_reaper_task.cancel()

    await db.shutdown()


# ── txhub share reaper ──────────────────────────────────────────────────
# Hardlink shares MUST be cleaned up or they keep the source data alive on the
# volume past the share's life (governance tail). Expiry is otherwise lazy and there
# is no other background job. Guard with a Postgres advisory lock so that, across the
# N gunicorn workers, only ONE runs the sweep at a time.
_txhub_reaper_task = None
_TXHUB_REAP_LOCK = 0x7478687562726561          # arbitrary constant advisory-lock key


async def _txhub_reaper():
    from app.lister import txhub_reap, txhub_quarantine_remove
    from app.config import QUARANTINE_TTL_DAYS
    interval = int(os.getenv("FEX_TXHUB_REAP_INTERVAL_S", "300"))
    while True:
        try:
            await asyncio.sleep(interval)
            async with db.pg_pool.acquire() as conn:
                if not await conn.fetchval("SELECT pg_try_advisory_lock($1)", _TXHUB_REAP_LOCK):
                    continue                    # another worker holds the sweep this round
                try:
                    # First-class shares: reap when deleted, expired, or an ephemeral
                    # quick-share whose last active link has died.
                    rows = await conn.fetch(
                        "SELECT id, share_dir FROM txhub_shares n "
                        "WHERE reaped_at IS NULL AND share_dir IS NOT NULL AND ("
                        "  status='deleted' "
                        "  OR (expires_at IS NOT NULL AND expires_at <= now()) "
                        "  OR (ephemeral AND NOT EXISTS (SELECT 1 FROM links l "
                        "        WHERE l.share_id = n.id AND l.status='active' AND l.expires_at > now()))"
                        ")")
                    for r in rows:
                        ok, err = await txhub_reap(r["share_dir"])
                        if ok:
                            await conn.execute(
                                "UPDATE txhub_shares SET reaped_at=now(), status='deleted' WHERE id=$1", r["id"])
                            await conn.execute(
                                "UPDATE links SET share_reaped_at=now() WHERE share_id=$1", r["id"])
                        else:
                            log.warning("txhub_sweep_reap_failed", share_id=r["id"], error=err)
                    # Legacy per-link shares (pre-migration, no share_id).
                    legacy = await conn.fetch(
                        "SELECT id, share_dir FROM links "
                        "WHERE txhub_backed AND share_id IS NULL AND share_reaped_at IS NULL "
                        "AND share_dir IS NOT NULL AND (status IN ('revoked','expired') OR expires_at <= now())")
                    for r in legacy:
                        ok, err = await txhub_reap(r["share_dir"])
                        if ok:
                            await conn.execute(
                                "UPDATE links SET share_reaped_at=now(), "
                                "status = CASE WHEN status='active' THEN 'expired' ELSE status END WHERE id=$1", r["id"])
                        else:
                            log.warning("txhub_sweep_reap_failed", link_id=r["id"], error=err)
                    # Auto-expire uploads left in quarantine too long (Finding 7): discard the bytes and
                    # mark them rejected, so the shared quarantine area can't accrete pending files forever.
                    stale = []
                    if QUARANTINE_TTL_DAYS > 0:
                        stale = await conn.fetch(
                            "SELECT id, quarantine_path FROM txhub_uploads "
                            "WHERE status IN ('scanning','pending') "
                            "AND created_at < now() - make_interval(days => $1)", QUARANTINE_TTL_DAYS)
                        for u in stale:
                            await txhub_quarantine_remove(u["quarantine_path"])
                            await conn.execute(
                                "UPDATE txhub_uploads SET status='rejected', reviewed_by='system', "
                                "reviewed_at=now(), review_comment='auto-expired from quarantine' WHERE id=$1",
                                u["id"])
                    if rows or legacy or stale:
                        log.info("txhub_sweep", shares=len(rows), legacy=len(legacy),
                                 quarantine_expired=len(stale))
                finally:
                    await conn.execute("SELECT pg_advisory_unlock($1)", _TXHUB_REAP_LOCK)
        except asyncio.CancelledError:
            raise
        except Exception as e:                  # never let the reaper die on a transient error
            log.warning("txhub_reaper_error", error=str(e))





# ---------------------------------------------------------------------------

# Routers

# ---------------------------------------------------------------------------



app.include_router(auth_routes.router)

app.include_router(files.router)

app.include_router(links.router)

app.include_router(upload.router)

app.include_router(internal.router)

app.include_router(health.router)

app.include_router(activity.router)

app.include_router(shares.router)

app.include_router(share_requests.router)

app.include_router(orgs.router)





# ---------------------------------------------------------------------------

# Exception handlers

# ---------------------------------------------------------------------------





@app.exception_handler(404)



async def not_found(request: Request, exc):



    return JSONResponse({"error": "not found"}, status_code=404)





# Every 401/403 is a denial we must audit (auth/access/transfer/admin). We derive
# the event from the request path so denials line up with the matching successes
# (e.g. a rejected /action/link/revoke -> `link.revoke` outcome=denied). Denial
# auditing is best-effort: the action was already refused, so a failed audit write
# is logged (audit_write_failed) but never masks the original denial.
_DENIAL_EVENTS = {
    "/action/oauth/callback":   ("login",                 audit.AUTH),
    "/action/oauth/login":      ("login",                 audit.AUTH),
    "/action/logout":           ("logout",                audit.AUTH),
    "/action/link/new":         ("link.create",           audit.ADMIN),
    "/action/link/batch":       ("link.create",           audit.ADMIN),
    "/action/link/ttl":         ("link.ttl",              audit.ADMIN),
    "/action/link/revoke":      ("link.revoke",           audit.ADMIN),
    "/action/request/new":      ("request.create",        audit.ADMIN),
    "/action/request/approve":  ("request.approve",       audit.ADMIN),
    "/action/request/deny":     ("request.deny",          audit.ADMIN),
    "/action/upload/init":      ("upload.init",           audit.TRANSFER),
    "/action/upload/nfs":       ("file.upload",           audit.TRANSFER),
    "/action/download":         ("file.download",         audit.TRANSFER),
    "/action/link/download":    ("file.download",         audit.TRANSFER),
    "/action/download-archive": ("file.download_archive", audit.TRANSFER),
    "/internal/verify-link":    ("link.download",         audit.TRANSFER),
    "/internal/verify-upload":  ("upload.verify",         audit.TRANSFER),
    "/api/activity":            ("activity.read",         audit.ADMIN),
    "/action/activity/export":  ("activity.export",       audit.ADMIN),
}


async def _audit_denied(request: Request, status: int, exc):
    path = request.url.path
    try:
        user = read_session(request) or {}
    except Exception:
        user = {}
    # A 401 with no session on an unmapped path is just "not logged in yet"
    # (routine SPA polling), not a security denial — don't table those.
    if status == 401 and not user and path not in _DENIAL_EVENTS:
        return
    event, category = _DENIAL_EVENTS.get(path, ("access.denied", audit.ACCESS))
    detail = {"path": path, "method": request.method, "status": status}
    reason = getattr(exc, "detail", None)
    if reason:
        detail["reason"] = str(reason)
    try:
        await audit.record(
            event, category=category, outcome="denied",
            actor=user.get("user_id"), actor_roles=user.get("roles", []),
            source=get_source(request), ip=audit.client_ip(request),
            target=request.query_params.get("path"), detail=detail,
        )
    except Exception:
        pass  # best-effort: never let a denial-audit failure mask the denial itself


@app.exception_handler(403)



async def forbidden(request: Request, exc):



    await _audit_denied(request, 403, exc)

    return JSONResponse({"error": "forbidden"}, status_code=403)





@app.exception_handler(401)



async def unauthorized(request: Request, exc):



    await _audit_denied(request, 401, exc)

    # Real browser NAVIGATIONS (Sec-Fetch-Mode: navigate, or a legacy text/html request) get bounced
    # to the login page. XHR/fetch calls — and /internal/ service calls — instead get a real 401 JSON,
    # so the SPA can detect session expiry directly rather than silently following a 303 to the login
    # HTML (which read as "content unavailable" and mis-rendered expiry as "access withdrawn").
    sfm = request.headers.get("sec-fetch-mode", "").lower()

    accept = request.headers.get("accept", "")

    is_navigation = sfm == "navigate" or (not sfm and "text/html" in accept)

    if is_navigation and not request.url.path.startswith("/internal/"):

        return RedirectResponse(url="/login.html", status_code=303)

    return JSONResponse({"error": "unauthorized"}, status_code=401)





@app.exception_handler(Exception)



async def global_exception_handler(request: Request, exc: Exception):



    import traceback



    # Keep the traceback in the server log ONLY — never serialize it (or str(exc)) into the response
    # body, which would leak absolute paths / module layout / library versions to any caller, including
    # on pre-auth routes (Finding 3).
    log.error("unhandled_exception", error=str(exc), traceback=traceback.format_exc())



    return JSONResponse(



        status_code=500,



        content={"error": "Internal Server Error"}



    )



# Import needs to be at the very end of the file so all functions and vars are definedand can be imported and used

from app.oauth import router as oauth_router

app.include_router(oauth_router)
