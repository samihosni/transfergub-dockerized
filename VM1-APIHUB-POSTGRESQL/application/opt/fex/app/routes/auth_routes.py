import asyncio

import secrets

from datetime import timedelta



from fastapi import APIRouter, Request, Response, Form

from fastapi.responses import HTMLResponse, RedirectResponse



from app import db

from app.logging_conf import log

from app.utils import now_utc

from app.config import SESSION_TTL_H

from app.auth.ldap_auth import ldap_authenticate

from app.auth.local_auth import local_authenticate

from app.auth.session import (

    create_session_cookie,

    create_csrf_token,

    read_session,

    get_source,

    SESSION_COOKIE,

    CSRF_COOKIE,

    SESSION_MAX_AGE,

)



router = APIRouter()



# ---------------------------------------------------------------------------

# LOGIN / LOGOUT

# ---------------------------------------------------------------------------





@router.post("/action/login")



async def login(



    request: Request,



    response: Response,



    username: str = Form(...),



    password: str = Form(...),



    csrf_token: str = Form(default=""),



):



    user_info = await asyncio.to_thread(ldap_authenticate, username, password)

    if not user_info:

        # local_authenticate uses blocking psycopg2 I/O -- must also run in

        # a thread, or a slow/unresponsive Postgres stalls the whole event

        # loop (every other in-flight request) for the duration of the call.

        user_info = await asyncio.to_thread(local_authenticate, username, password)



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



    async with db.pg_pool.acquire() as conn:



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





@router.post("/action/logout")



async def logout(request: Request):



    try:



        user = read_session(request)



        if user and user.get("session_id"):



            try:



                async with db.pg_pool.acquire(timeout=2.0) as conn:



                    await conn.execute("DELETE FROM sessions WHERE session_id=$1", user["session_id"])



            except Exception as e:



                log.warning("logout_db_fail", error=str(e))



    except Exception as e:



        log.error("logout_error", error=str(e))







    resp = RedirectResponse(url="/login.html", status_code=302)



    resp.delete_cookie(SESSION_COOKIE, path="/")



    resp.delete_cookie(CSRF_COOKIE,    path="/")



    return resp
