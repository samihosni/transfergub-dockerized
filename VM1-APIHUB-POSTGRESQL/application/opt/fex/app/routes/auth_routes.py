"""
app/routes/auth_routes.py

Login is SSO-only (see app/oauth.py). This module handles logout: it clears the
app session AND ends the Keycloak SSO session (RP-initiated logout) before
returning to the portal's login page. Without ending the IdP session, the next
"Login with SSO" would silently re-authenticate the same user — you could never
switch users.
"""
import os
from urllib.parse import quote

from fastapi import APIRouter, Request
from fastapi.responses import RedirectResponse

from app import db
from app import audit
from app.logging_conf import log
from app.auth.session import read_session, get_source, SESSION_COOKIE, CSRF_COOKIE

router = APIRouter()

# Keycloak's public (browser-facing) end-session endpoint + client id.
_KC_LOGOUT = os.getenv("OAUTH_END_SESSION_URL", "")
_CLIENT_ID = os.getenv("OAUTH_CLIENT_ID", "")


def _post_logout_url(request: Request) -> str:
    """The portal login page to land on after logout: derived from the same
    per-portal redirect URI the login flow uses (internal vs external)."""
    src = get_source(request)
    redirect = os.getenv("OAUTH_REDIRECT_URI_EXTERNAL", "") if src == "external" \
        else os.getenv("OAUTH_REDIRECT_URI", "")
    base = redirect.rsplit("/action/", 1)[0] if redirect else ""
    return f"{base}/login.html" if base else "/login.html"


@router.post("/action/logout")
async def logout(request: Request):
    user = None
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

    await audit.record("logout", category=audit.AUTH,
                       actor=(user or {}).get("user_id"),
                       actor_roles=(user or {}).get("roles", []),
                       source=get_source(request), ip=audit.client_ip(request))

    post_logout = _post_logout_url(request)
    if _KC_LOGOUT:
        params = f"post_logout_redirect_uri={quote(post_logout, safe='')}"
        id_token = (user or {}).get("id_token")
        # id_token_hint makes Keycloak log out without a confirmation prompt;
        # client_id is the fallback when the token isn't on the session.
        params += f"&id_token_hint={id_token}" if id_token else f"&client_id={_CLIENT_ID}"
        dest = f"{_KC_LOGOUT}?{params}"
    else:
        dest = post_logout

    resp = RedirectResponse(url=dest, status_code=302)
    resp.delete_cookie(SESSION_COOKIE, path="/")
    resp.delete_cookie(CSRF_COOKIE, path="/")
    return resp
