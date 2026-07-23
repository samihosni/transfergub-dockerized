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
import time



from fastapi import FastAPI, Request

from fastapi.responses import JSONResponse, RedirectResponse

from fastapi.templating import Jinja2Templates

from starlette.middleware.sessions import SessionMiddleware



from app import db

from app.logging_conf import log

from app.routes import auth_routes, files, links, requests, upload, internal, health, activity
from app import audit
from app import metrics
from app.auth.session import read_session, get_source

from app.config import SESSION_MIDDLEWARE_SECRET



# ---------------------------------------------------------------------------

# App + Templates

# ---------------------------------------------------------------------------





app = FastAPI(title="FEX API Hub", docs_url=None, redoc_url=None)



app.add_middleware(SessionMiddleware, secret_key=SESSION_MIDDLEWARE_SECRET)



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





@app.on_event("shutdown")



async def shutdown():



    await db.shutdown()





# ---------------------------------------------------------------------------

# Routers

# ---------------------------------------------------------------------------



app.include_router(auth_routes.router)

app.include_router(files.router)

app.include_router(links.router)

app.include_router(requests.router)

app.include_router(upload.router)

app.include_router(internal.router)

app.include_router(health.router)

app.include_router(activity.router)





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

    if request.url.path.startswith("/internal/"):



        return JSONResponse({"error": "unauthorized"}, status_code=401)



    return RedirectResponse(url="/login.html", status_code=303)





@app.exception_handler(Exception)



async def global_exception_handler(request: Request, exc: Exception):



    import traceback



    log.error("unhandled_exception", error=str(exc), traceback=traceback.format_exc())



    return JSONResponse(



        status_code=500,



        content={"error": "Internal Server Error", "detail": str(exc), "traceback": traceback.format_exc()}



    )



# Import needs to be at the very end of the file so all functions and vars are definedand can be imported and used

from app.oauth import router as oauth_router

app.include_router(oauth_router)
