#!/usr/bin/env python3

"""

FEX API Hub - main.py

Node: apihub.odendemo.data (10.202.148.184)

Port: 8443 (HTTP, no certs for now)



Endpoints:

  POST /action/login           - AD LDAP auth, creates session

  POST /action/logout          - destroys session

  GET  /api/files              - list user's files from MongoDB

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

import  hashlib, secrets, hmac

import os

import asyncio

import secrets

import hashlib

import logging

import aiofiles

from datetime import datetime, timezone, timedelta

from typing import Optional



import ldap

import ldap.filter

import httpx

import asyncpg
import psycopg2

import motor.motor_asyncio

import structlog



from fastapi import FastAPI, Request, Response, Depends, HTTPException, Form, UploadFile, File

from fastapi.responses import HTMLResponse, RedirectResponse, JSONResponse

from fastapi.templating import Jinja2Templates

from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired



# ---------------------------------------------------------------------------

# Config

# ---------------------------------------------------------------------------



POSTGRES_DSN     = os.getenv("POSTGRES_DSN",     "postgresql://fex_api:1920@10.202.148.175:5432/fexdb")
PG_DSN_SYNC      = POSTGRES_DSN  # sync (psycopg2) connection string for local_authenticate

MONGO_URL        = os.getenv("MONGO_URL",        "mongodb://mongoadmin:root@10.202.148.175:27017/lustre_metadata?authSource=admin")

MONGO_DB         = os.getenv("MONGO_DB",         "lustre_metadata")

DATAMOVER_URL    = os.getenv("DATAMOVER_URL",    "http://10.202.148.174:9443")

DATAMOVER_BASE   = os.getenv("DATAMOVER_BASE_URL","https://datamover.odendemo.data")

AD_HOST          = os.getenv("AD_HOST",          "ldap://int.oden2.com")

AD_DOMAIN        = os.getenv("AD_DOMAIN",        "int.oden2.com")

AD_BASE_DN       = os.getenv("AD_BASE_DN",       "DC=int,DC=oden2,DC=com")

SESSION_SECRET   = os.getenv("SESSION_SECRET",   "change-this-to-64-random-chars-lab-use-only")

CSRF_SECRET      = os.getenv("CSRF_SECRET",      "another-64-random-chars-different-from-session")

SESSION_TTL_H    = int(os.getenv("SESSION_TTL_H","8"))

LOG_LEVEL        = os.getenv("LOG_LEVEL",        "info")

LUSTRE_BASE      = os.getenv("LUSTRE_BASE",      "/mnt/remote_tmp")


# Local fallback users — used when LDAP is unavailable or returns no match.
# Generate a hash with:
#   python3 -c "import hashlib,secrets,sys; s=secrets.token_hex(16); h=hashlib.pbkdf2_hmac('sha256',sys.argv[1].encode(),s.encode(),260000).hex(); print(f'sha256${s}${h}')" 'yourpassword'
LOCAL_USERS: dict[str, dict] = {
    "localuser": {
        "password_hash": "sha256$f7c0be89d765070ebba6edf838c74632$b48546b137992d28006eac6e8bdf98b3fd6c96df30ffa170b43491e63510797f",
        "email": "localuser@example.com",
        "display_name": "Local User",
        "roles": ["3P_USER"],
        "uid": 0,
        "gid": 0,
    },
}


def _verify_local_password(password: str, stored_hash: str) -> bool:
    try:
        algo, salt, expected = stored_hash.split("$")
        if algo != "sha256":
            return False
        actual = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 260000).hex()
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def local_authenticate(username: str, password: str) -> Optional[dict]:

    """

    Authenticate a local (3P) user against the Postgres `users` table.

    Runs synchronously via psycopg2 inside asyncio.to_thread() from the

    login endpoint, so no event-loop conflicts with the asyncpg pool.

    """

    try:

        conn = psycopg2.connect(PG_DSN_SYNC)

        cur = conn.cursor()

        cur.execute(

            "SELECT password_hash, email, display_name, roles, is_active "

            "FROM users WHERE username=%s",

            (username,),

        )

        row = cur.fetchone()

        cur.close()

        conn.close()

    except Exception as e:

        log.error("local_authenticate_db_error", error=str(e))

        return None



    if not row:

        return None



    password_hash, email, display_name, roles, is_active = row

    if not is_active:

        return None

    if not _verify_local_password(password, password_hash):

        return None



    return {

        "user_id":      f"{username}@{AD_DOMAIN}",

        "email":        email,

        "display_name": display_name,

        "roles":        list(roles),

        "uid":          None,

        "gid":          None,

    }



# AD secondary group CN → Platform Role

GROUP_ROLE_MAP = {

    "hpe-access": "VCC_USER",

}



# Primary GID → Platform Role

PRIMARY_GID_ROLE_MAP = {

    50000: "VCC_USER",  # hpe-access

}

# Specific UID → Platform Role
UID_ROLE_MAP = {
    23046: "VCC_USER",  # bouchmel
}



# ---------------------------------------------------------------------------

# Logging

# ---------------------------------------------------------------------------



structlog.configure(

    processors=[

        structlog.processors.TimeStamper(fmt="iso"),

        structlog.processors.JSONRenderer(),

    ]

)

log = structlog.get_logger()



# ---------------------------------------------------------------------------

# App + Templates

# ---------------------------------------------------------------------------



app = FastAPI(title="FEX API Hub", docs_url=None, redoc_url=None)



@app.middleware("http")

async def timeout_middleware(request: Request, call_next):

    try:

        return await asyncio.wait_for(call_next(request), timeout=300.0)  # 5min for uploads

    except asyncio.TimeoutError:

        return JSONResponse(status_code=504, content={"error": "Request Timeout"})



templates = Jinja2Templates(directory="/opt/fex/app/templates")



# ---------------------------------------------------------------------------

# Serializers

# ---------------------------------------------------------------------------



session_serializer = URLSafeTimedSerializer(SESSION_SECRET, salt="session")

csrf_serializer    = URLSafeTimedSerializer(CSRF_SECRET,    salt="csrf")



# ---------------------------------------------------------------------------

# DB connections

# ---------------------------------------------------------------------------



pg_pool: asyncpg.Pool = None

mongo_client: motor.motor_asyncio.AsyncIOMotorClient = None

mongo_db = None



@app.on_event("startup")

async def startup():

    global pg_pool, mongo_client, mongo_db

    pg_pool = await asyncpg.create_pool(POSTGRES_DSN, min_size=5, max_size=50, command_timeout=10)

    mongo_client = motor.motor_asyncio.AsyncIOMotorClient(MONGO_URL, serverSelectionTimeoutMS=5000)

    mongo_db = mongo_client[MONGO_DB]

    log.info("startup_complete", postgres="ok", mongo="ok")



@app.on_event("shutdown")

async def shutdown():

    await pg_pool.close()

    mongo_client.close()



# ---------------------------------------------------------------------------

# LDAP Authentication

# ---------------------------------------------------------------------------



def ldap_authenticate(username: str, password: str) -> Optional[dict]:

    conn = None

    try:

        conn = ldap.initialize(AD_HOST)

        conn.set_option(ldap.OPT_REFERRALS, 0)

        conn.set_option(ldap.OPT_PROTOCOL_VERSION, 3)

        conn.set_option(ldap.OPT_NETWORK_TIMEOUT, 10)



        upn = f"{username}@{AD_DOMAIN}"

        conn.simple_bind_s(upn, password)



        search_filter = ldap.filter.filter_format(

            "(&(objectClass=user)(sAMAccountName=%s))", [username]

        )

        results = conn.search_s(

            AD_BASE_DN, ldap.SCOPE_SUBTREE, search_filter,

            ["sAMAccountName", "mail", "memberOf", "displayName", "uidNumber", "gidNumber"]

        )

        if not results:

            return None



        dn, attrs = results[0]

        member_of = [m.decode() for m in attrs.get("memberOf", [])]

        uid = int(attrs.get("uidNumber", [b"65534"])[0].decode())

        gid = int(attrs.get("gidNumber", [b"65534"])[0].decode())



        roles = []

        for group_dn in member_of:

            cn = group_dn.split(",")[0].replace("CN=", "").lower()

            cn_prefix = cn.split("@")[0] if "@" in cn else cn

            if cn_prefix in GROUP_ROLE_MAP:

                role = GROUP_ROLE_MAP[cn_prefix]

                if role not in roles:

                    roles.append(role)



        if gid in PRIMARY_GID_ROLE_MAP:

            role = PRIMARY_GID_ROLE_MAP[gid]

            if role not in roles:

                roles.append(role)



        if uid in UID_ROLE_MAP:
            role = UID_ROLE_MAP[uid]
            if role not in roles:
                roles.append(role)

        if not roles:

            log.warning("ldap_no_role", username=username, groups=member_of, gid=gid)

            return None



        return {

            "user_id":      upn,

            "email":        attrs.get("mail", [upn.encode()])[0].decode(),

            "display_name": attrs.get("displayName", [username.encode()])[0].decode(),

            "roles":        roles,

            "uid":          uid,

            "gid":          gid,

        }



    except ldap.INVALID_CREDENTIALS:

        return None

    except Exception as e:

        log.error("ldap_error", error=str(e))

        return None

    finally:

        if conn:

            try:

                conn.unbind_s()

            except Exception:

                pass



# ---------------------------------------------------------------------------

# Session helpers

# ---------------------------------------------------------------------------



SESSION_COOKIE  = "fex_session"

CSRF_COOKIE     = "fex_csrf"

SESSION_MAX_AGE = SESSION_TTL_H * 3600



def create_session_cookie(user_info: dict) -> str:

    return session_serializer.dumps(user_info)



def read_session(request: Request) -> Optional[dict]:

    token = request.cookies.get(SESSION_COOKIE)

    if not token:

        return None

    try:

        data = session_serializer.loads(token, max_age=SESSION_MAX_AGE)

        return data

    except (BadSignature, SignatureExpired):

        return None



def create_csrf_token() -> str:

    return csrf_serializer.dumps(secrets.token_hex(16))



def verify_csrf(request: Request, form_token: str) -> bool:

    cookie_token = request.cookies.get(CSRF_COOKIE)

    if not cookie_token or not form_token:

        return False

    try:

        csrf_serializer.loads(cookie_token, max_age=SESSION_MAX_AGE)

        csrf_serializer.loads(form_token,   max_age=SESSION_MAX_AGE)

        return True

    except Exception:

        return False



def require_session(request: Request) -> dict:

    user = read_session(request)

    if not user:

        raise HTTPException(status_code=401, detail="Not authenticated")

    return user



def require_role(roles: list[str]):

    def checker(user: dict = Depends(require_session)):

        if not any(r in user.get("roles", []) for r in roles):

            raise HTTPException(status_code=403, detail="Forbidden")

        return user

    return checker



def get_source(request: Request) -> str:

    return request.headers.get("X-Source", "internal")



# ---------------------------------------------------------------------------

# Helpers

# ---------------------------------------------------------------------------



def file_path_hash(path: str) -> str:

    return hashlib.sha256(path.encode()).hexdigest()



def now_utc():

    return datetime.now(timezone.utc)



def safe_filename(filename: str) -> str:

    """Strip path traversal, keep only the basename."""

    return os.path.basename(filename).replace("..", "").strip()



# ---------------------------------------------------------------------------

# Datamover Verification (NGINX auth_request for downloads)

# ---------------------------------------------------------------------------



@app.get("/internal/verify-link")

async def verify_link(request: Request, token: str):

    log.info("verify_link_request", token=token, client=request.client.host)

    if not token:

        raise HTTPException(status_code=401, detail="Missing token")



    try:

        async with pg_pool.acquire(timeout=5.0) as conn:

            row = await conn.fetchrow(

                "SELECT file_path, status, expires_at FROM links WHERE dm_token=$1",

                token

            )

            if not row:

                raise HTTPException(status_code=401, detail="Invalid token")

            if row["status"] != "active":

                raise HTTPException(status_code=403, detail="Token revoked or inactive")

            if now_utc() > row["expires_at"]:

                await conn.execute("UPDATE links SET status='expired' WHERE dm_token=$1", token)

                raise HTTPException(status_code=403, detail="Token expired")



            await conn.execute("UPDATE links SET usage_count = usage_count + 1 WHERE dm_token=$1", token)

            log.info("verify_link_success", token=token, path=row["file_path"])

            return Response(

                content="OK",

                status_code=200,

                headers={"X-File-Path": row["file_path"]}

            )

    except HTTPException:

        raise

    except Exception as e:

        log.error("verify_link_error", token=token, error=str(e))

        raise



# ---------------------------------------------------------------------------

# Upload - verify (NGINX auth_request for uploads)

# ---------------------------------------------------------------------------



@app.get("/internal/verify-upload")

async def verify_upload(request: Request):

    """Called by datamover nginx before allowing an upload."""

    upload_token = request.headers.get("X-Upload-Token", "")

    filename     = request.headers.get("X-Filename", "")



    if not upload_token:

        raise HTTPException(status_code=401, detail="Missing upload token")



    try:

        async with pg_pool.acquire(timeout=5.0) as conn:

            row = await conn.fetchrow(

                """

                SELECT user_id, upload_path, status, expires_at

                FROM upload_sessions

                WHERE upload_token=$1

                """,

                upload_token

            )

            if not row:

                raise HTTPException(status_code=401, detail="Invalid upload token")

            if row["status"] != "active":

                raise HTTPException(status_code=403, detail="Upload session expired or used")

            if now_utc() > row["expires_at"]:

                await conn.execute("UPDATE upload_sessions SET status='expired' WHERE upload_token=$1", upload_token)

                raise HTTPException(status_code=403, detail="Upload token expired")



            safe_name   = safe_filename(filename) if filename else "upload"

            upload_path = os.path.join(row["upload_path"], safe_name)



            log.info("verify_upload_success", token=upload_token, path=upload_path)

            return Response(

                content="OK",

                status_code=200,

                headers={

                    "X-Upload-Path": upload_path,

                    "X-User-Id":     row["user_id"],

                }

            )

    except HTTPException:

        raise

    except Exception as e:

        log.error("verify_upload_error", error=str(e))

        raise



# ---------------------------------------------------------------------------

# Upload - receive (called by datamover nginx after auth passes)

# ---------------------------------------------------------------------------




# ---------------------------------------------------------------------------

# Upload - init (called by frontend to get an upload token)

# ---------------------------------------------------------------------------



@app.post("/action/upload/init")

async def init_upload(

    request: Request,

    filename:   str = Form(...),

    csrf_token: str = Form(...),

    user: dict = Depends(require_role(["VCC_USER", "ZA_USER"])),

):

    if not verify_csrf(request, csrf_token):

        raise HTTPException(status_code=403, detail="CSRF check failed")



    safe_name = safe_filename(filename)

    if not safe_name:

        raise HTTPException(status_code=400, detail="Invalid filename")



    username   = user["user_id"].split("@")[0]

    upload_dir = os.path.join(LUSTRE_BASE, f"{username}_dir")



    upload_token = secrets.token_urlsafe(48)

    expires_at   = now_utc() + timedelta(hours=1)  # upload token valid for 1 hour



    async with pg_pool.acquire() as conn:

        await conn.execute(

            """

            INSERT INTO upload_sessions (upload_token, user_id, upload_path, expires_at)

            VALUES ($1, $2, $3, $4)

            """,

            upload_token,

            user["user_id"],

            upload_dir,

            expires_at,

        )



    upload_url = f"{DATAMOVER_BASE}/ul/{upload_token}"

    log.info("upload_init", user=user["user_id"], dir=upload_dir, file=safe_name)



    return JSONResponse({

        "upload_url":    upload_url,

        "upload_token":  upload_token,

        "filename":      safe_name,

        "expires_at":    expires_at.isoformat(),

    })



# ---------------------------------------------------------------------------

# Health check

# ---------------------------------------------------------------------------



@app.get("/health")

async def health():

    return {"status": "ok"}



# ---------------------------------------------------------------------------

# LOGIN / LOGOUT

# ---------------------------------------------------------------------------



@app.post("/action/login")

async def login(

    request: Request,

    response: Response,

    username: str = Form(...),

    password: str = Form(...),

    csrf_token: str = Form(default=""),

):

    user_info = await asyncio.to_thread(ldap_authenticate, username, password)
    if not user_info:
        user_info = local_authenticate(username, password)

    if not user_info:

        log.warning("login_failed", username=username, ip=request.client.host)

        return HTMLResponse(

            content="<p>Invalid credentials.</p><a href='/login.html'>Try again</a>",

            status_code=401,

        )



    source = get_source(request)

    if "3P_USER" in user_info["roles"] and source != "external":

        return HTMLResponse(content="<p>3P users must use the external portal.</p>", status_code=403)



    session_id = secrets.token_hex(64)

    expires_at = now_utc() + timedelta(hours=SESSION_TTL_H)

    async with pg_pool.acquire() as conn:

        await conn.execute(

            """

            INSERT INTO sessions (session_id, user_id, user_email, roles, source, expires_at, ip_address)

            VALUES ($1, $2, $3, $4, $5, $6, $7)

            """,

            session_id,

            user_info["user_id"],

            user_info["email"],

            user_info["roles"],

            source,

            expires_at,

            request.client.host,

        )



    user_info["session_id"] = session_id

    cookie_val = create_session_cookie(user_info)

    csrf_val   = create_csrf_token()



    resp = RedirectResponse(url="/index.html", status_code=303)

    resp.set_cookie(SESSION_COOKIE, cookie_val, httponly=True,  samesite="lax", max_age=SESSION_MAX_AGE)

    resp.set_cookie(CSRF_COOKIE,    csrf_val,   httponly=False, samesite="lax", max_age=SESSION_MAX_AGE)



    log.info("login_ok", user=user_info["user_id"], roles=user_info["roles"], source=source)

    return resp





@app.post("/action/logout")

async def logout(request: Request):

    try:

        user = read_session(request)

        if user and user.get("session_id"):

            try:

                async with pg_pool.acquire(timeout=2.0) as conn:

                    await conn.execute("DELETE FROM sessions WHERE session_id=$1", user["session_id"])

            except Exception as e:

                log.warning("logout_db_fail", error=str(e))

    except Exception as e:

        log.error("logout_error", error=str(e))



    resp = RedirectResponse(url="/login.html", status_code=302)

    resp.delete_cookie(SESSION_COOKIE, path="/")

    resp.delete_cookie(CSRF_COOKIE,    path="/")

    return resp



# ---------------------------------------------------------------------------

# FILES

# ---------------------------------------------------------------------------



@app.get("/api/files")

async def list_files(request: Request, user: dict = Depends(require_session)):

    user_id = user["user_id"]

    roles   = user.get("roles", [])



    try:

        collection = mongo_db["files"]

        cursor = collection.find({"$or": [{"owner": user_id}, {"user": user_id}]}, {"_id": 0})

        files = await cursor.to_list(length=500)



        for f in files:

            if "mtime" in f and hasattr(f["mtime"], "isoformat"):

                f["mtime"] = f["mtime"].isoformat()



        is_3p = "3P_USER" in roles

        if is_3p:

            for f in files:

                f.pop("size", None)

                f["readonly"] = True

    except Exception as e:

        import traceback

        return JSONResponse({"error": str(e), "traceback": traceback.format_exc()}, status_code=500)



    return JSONResponse({

        "user":                 user_id,

        "roles":                roles,

        "files":                files,

        "can_generate_links":   not is_3p,

        "can_approve_requests": "VCC_USER" in roles,

        "can_upload":           "VCC_USER" in roles or "ZA_USER" in roles,

    })



# ---------------------------------------------------------------------------

# LINKS

# ---------------------------------------------------------------------------



@app.post("/action/link/new")

async def create_link(

    request: Request,

    file_path:  str = Form(...),

    link_type:  str = Form(...),

    ttl_h:      int = Form(...),

    csrf_token: str = Form(...),

    user: dict = Depends(require_role(["VCC_USER", "ZA_USER"])),

):

    if not verify_csrf(request, csrf_token):

        raise HTTPException(status_code=403, detail="CSRF check failed")

    if link_type not in ("https", "webdav", "https-zip", "https-tar"):

        raise HTTPException(status_code=400, detail="Invalid link_type")

    if not (1 <= ttl_h <= 168):

        raise HTTPException(status_code=400, detail="TTL must be 1-168 hours")



    base_url     = DATAMOVER_BASE

    dm_token     = secrets.token_urlsafe(48)

    expires_at   = now_utc() + timedelta(hours=ttl_h)

    role         = "VCC_USER" if "VCC_USER" in user["roles"] else "ZA_USER"



    if link_type == "webdav":

        stored_path  = file_path

        download_url = f"{base_url}/dav/{dm_token}"

    elif link_type == "https-tar":

        stored_path  = file_path

        download_url = f"{base_url}/dl-archive/{dm_token}?fmt=tar"

    elif link_type == "https-zip":

        stored_path  = file_path

        download_url = f"{base_url}/dl-archive/{dm_token}?fmt=zip"

    else:

        stored_path  = file_path

        download_url = f"{base_url}/dl/{dm_token}"



    async with pg_pool.acquire() as conn:

        link_id = await conn.fetchval(

            """

            INSERT INTO links

              (link_type, created_by, created_by_role, file_path, file_path_hash,

               expires_at, dm_token)

            VALUES ($1,$2,$3,$4,$5,$6,$7)

            RETURNING id

            """,

            link_type,

            user["user_id"],

            role,

            stored_path,

            file_path_hash(stored_path),

            expires_at,

            dm_token,

        )



    log.info("link_created", link_id=str(link_id), user=user["user_id"], file=file_path)

    return {

        "status":     "success",

        "link":       download_url,

        "link_id":    str(link_id),

        "link_type":  link_type,

        "expires_at": expires_at.isoformat(),

    }





# ---------------------------------------------------------------------------

# LINKS - update TTL (VCC/ZA only, must own the link)

# ---------------------------------------------------------------------------



@app.post("/action/link/ttl")

async def update_link_ttl(

    request: Request,

    link_id:    int = Form(...),

    ttl_h:      int = Form(...),

    csrf_token: str = Form(...),

    user: dict = Depends(require_role(["VCC_USER", "ZA_USER"])),

):

    if not verify_csrf(request, csrf_token):

        raise HTTPException(status_code=403, detail="CSRF check failed")

    if not (1 <= ttl_h <= 720):

        raise HTTPException(status_code=400, detail="TTL must be 1-720 hours")



    async with pg_pool.acquire() as conn:

        row = await conn.fetchrow(

            "SELECT created_by, status FROM links WHERE id=$1", link_id

        )

        if not row:

            raise HTTPException(status_code=404, detail="Link not found")

        if row["created_by"] != user["user_id"]:

            raise HTTPException(status_code=403, detail="Not your link")

        if row["status"] != "active":

            raise HTTPException(status_code=409, detail="Link is not active")



        new_expires = now_utc() + timedelta(hours=ttl_h)

        await conn.execute(

            "UPDATE links SET expires_at=$1 WHERE id=$2",

            new_expires, link_id

        )



    log.info("link_ttl_updated", link_id=link_id, user=user["user_id"], new_ttl_h=ttl_h)

    return JSONResponse({"status": "updated", "expires_at": new_expires.isoformat()})

@app.post("/action/link/revoke")

async def revoke_link(

    request: Request,

    link_id:    int = Form(...),

    csrf_token: str = Form(...),

    user: dict = Depends(require_role(["VCC_USER", "ZA_USER"])),

):

    if not verify_csrf(request, csrf_token):

        raise HTTPException(status_code=403, detail="CSRF check failed")



    async with pg_pool.acquire() as conn:

        row = await conn.fetchrow(

            "SELECT dm_token, created_by, status FROM links WHERE id=$1", link_id,

        )

        if not row:

            raise HTTPException(status_code=404, detail="Link not found")

        if row["created_by"] != user["user_id"]:

            raise HTTPException(status_code=403, detail="Not your link")

        if row["status"] != "active":

            raise HTTPException(status_code=409, detail="Link already revoked or expired")



        await conn.execute(

            "UPDATE links SET status='revoked', revoked_at=$1, revoked_by=$2 WHERE id=$3",

            now_utc(), user["user_id"], link_id,

        )



    log.info("link_revoked", link_id=link_id, user=user["user_id"])

    return JSONResponse({"status": "revoked"})





@app.get("/api/links")

async def list_links(

    request: Request,

    user: dict = Depends(require_role(["VCC_USER", "ZA_USER"])),

):

    async with pg_pool.acquire() as conn:

        rows = await conn.fetch(

            """

            SELECT id, link_type, file_path, created_at, expires_at, status,

                   usage_count, revoked_at, dm_token

            FROM links

            WHERE created_by=$1

            ORDER BY created_at DESC

            LIMIT 100

            """,

            user["user_id"],

        )

    links = [dict(r) for r in rows]

    for lnk in links:

        lnk["id"]         = str(lnk["id"])

        lnk["created_at"] = lnk["created_at"].isoformat() if lnk["created_at"] else None

        lnk["expires_at"] = lnk["expires_at"].isoformat() if lnk["expires_at"] else None

        lnk["revoked_at"] = lnk["revoked_at"].isoformat() if lnk["revoked_at"] else None

    return JSONResponse({"links": links})



# ---------------------------------------------------------------------------

# REQUESTS

# ---------------------------------------------------------------------------



@app.post("/action/request/new")

async def submit_request(

    request: Request,

    file_path:     str = Form(...),

    link_type:     str = Form(...),

    justification: str = Form(...),

    ttl_h:         int = Form(...),

    csrf_token:    str = Form(...),

    user: dict = Depends(require_role(["3P_USER"])),

):

    if not verify_csrf(request, csrf_token):

        raise HTTPException(status_code=403, detail="CSRF check failed")

    if link_type not in ("https", "webdav", "https-tar"):

        raise HTTPException(status_code=400, detail="Invalid link_type")

    if not (1 <= ttl_h <= 168):

        raise HTTPException(status_code=400, detail="TTL must be 1-168 hours")

    if len(justification) < 10:

        raise HTTPException(status_code=400, detail="Justification too short")



    async with pg_pool.acquire() as conn:

        req_id = await conn.fetchval(

            """

            INSERT INTO requests

              (requester_id, requester_email, file_path, file_path_hash,

               link_type, justification, requested_ttl_h)

            VALUES ($1,$2,$3,$4,$5,$6,$7)

            RETURNING id

            """,

            user["user_id"], user["email"], file_path,

            file_path_hash(file_path), link_type, justification, ttl_h,

        )



    log.info("request_submitted", req_id=str(req_id), user=user["user_id"], file=file_path)

    return JSONResponse({"request_id": str(req_id), "status": "pending"})





@app.get("/api/requests")

async def list_requests(request: Request, user: dict = Depends(require_session)):

    roles = user.get("roles", [])



    async with pg_pool.acquire(timeout=5.0) as conn:

        if "VCC_USER" in roles:

            rows = await conn.fetch(

                """

                SELECT id, requester_id, requester_email, file_path, link_type,

                       justification, requested_ttl_h, status, created_at,

                       reviewed_by, reviewed_at, review_comment

                FROM requests ORDER BY created_at DESC LIMIT 200

                """

            )

        elif "3P_USER" in roles:

            rows = await conn.fetch(

                """

                SELECT r.id, r.file_path, r.link_type, r.justification, r.requested_ttl_h,

                       r.status, r.created_at, r.reviewed_at, r.review_comment,

                       l.dm_token, l.expires_at

                FROM requests r

                LEFT JOIN links l ON l.request_id = r.id

                WHERE r.requester_id=$1

                ORDER BY r.created_at DESC LIMIT 100

                """,

                user["user_id"],

            )

        else:

            raise HTTPException(status_code=403, detail="ZA users cannot view requests")



    reqs = [dict(r) for r in rows]

    for r in reqs:

        r["id"]          = str(r["id"])

        r["created_at"]  = r["created_at"].isoformat()  if r.get("created_at")  else None

        r["reviewed_at"] = r["reviewed_at"].isoformat() if r.get("reviewed_at") else None

        if "expires_at" in r:

            r["expires_at"] = r["expires_at"].isoformat() if r.get("expires_at") else None

    return JSONResponse({"requests": reqs})





@app.post("/action/request/approve")

async def approve_request(

    request: Request,

    request_id:     int = Form(...),

    review_comment: str = Form(default=""),

    csrf_token:     str = Form(...),

    user: dict = Depends(require_role(["VCC_USER"])),

):

    if not verify_csrf(request, csrf_token):

        raise HTTPException(status_code=403, detail="CSRF check failed")



    async with pg_pool.acquire(timeout=5.0) as conn:

        row = await conn.fetchrow("SELECT * FROM requests WHERE id=$1", request_id)

        if not row:

            raise HTTPException(status_code=404, detail="Request not found")

        if row["status"] != "pending":

            raise HTTPException(status_code=409, detail="Request already reviewed")



        dm_token     = secrets.token_urlsafe(48)

        expires_at   = now_utc() + timedelta(hours=row["requested_ttl_h"])

        base_url     = DATAMOVER_BASE

        download_url = f"{base_url}/dl/{dm_token}"



        link_id = await conn.fetchval(

            """

            INSERT INTO links

              (link_type, created_by, created_by_role, file_path, file_path_hash,

               expires_at, dm_token, request_id)

            VALUES ($1,$2,'VCC_USER',$3,$4,$5,$6,$7)

            RETURNING id

            """,

            row["link_type"], user["user_id"], row["file_path"],

            file_path_hash(row["file_path"]), expires_at, dm_token, request_id,

        )



        await conn.execute(

            """

            UPDATE requests

            SET status='approved', reviewed_by=$1, reviewed_at=$2, review_comment=$3

            WHERE id=$4

            """,

            user["user_id"], now_utc(), review_comment, request_id,

        )



    log.info("request_approved", request_id=request_id, reviewer=user["user_id"])

    return JSONResponse({

        "status":     "approved",

        "link_id":    str(link_id),

        "url":        download_url,

        "expires_at": expires_at.isoformat(),

    })





@app.post("/action/request/deny")

async def deny_request(

    request: Request,

    request_id:     int = Form(...),

    review_comment: str = Form(default=""),

    csrf_token:     str = Form(...),

    user: dict = Depends(require_role(["VCC_USER"])),

):

    if not verify_csrf(request, csrf_token):

        raise HTTPException(status_code=403, detail="CSRF check failed")



    async with pg_pool.acquire(timeout=5.0) as conn:

        row = await conn.fetchrow("SELECT status FROM requests WHERE id=$1", request_id)

        if not row:

            raise HTTPException(status_code=404, detail="Request not found")

        if row["status"] != "pending":

            raise HTTPException(status_code=409, detail="Request already reviewed")



        await conn.execute(

            """

            UPDATE requests

            SET status='denied', reviewed_by=$1, reviewed_at=$2, review_comment=$3

            WHERE id=$4

            """,

            user["user_id"], now_utc(), review_comment, request_id,

        )



    log.info("request_denied", request_id=request_id, reviewer=user["user_id"])

    return JSONResponse({"status": "denied"})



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

