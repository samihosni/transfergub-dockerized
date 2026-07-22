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



from fastapi import FastAPI, Request

from fastapi.responses import JSONResponse, RedirectResponse

from fastapi.templating import Jinja2Templates

from starlette.middleware.sessions import SessionMiddleware



from app import db

from app.logging_conf import log

from app.routes import auth_routes, files, links, requests, upload, internal, health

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





# ---------------------------------------------------------------------------

# Exception handlers

# ---------------------------------------------------------------------------





@app.exception_handler(404)



async def not_found(request: Request, exc):



    return JSONResponse({"error": "not found"}, status_code=404)





@app.exception_handler(403)



async def forbidden(request: Request, exc):



    return JSONResponse({"error": "forbidden"}, status_code=403)





@app.exception_handler(401)



async def unauthorized(request: Request, exc):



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
