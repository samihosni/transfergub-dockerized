import base64
import hashlib
import json
import secrets

from typing import Optional



from fastapi import Request, Depends, HTTPException

from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired

from cryptography.fernet import Fernet, InvalidToken



from app.config import SESSION_SECRET, CSRF_SECRET, SESSION_TTL_H



# ---------------------------------------------------------------------------

# Serializers

# ---------------------------------------------------------------------------



# The SESSION cookie is AEAD-ENCRYPTED (not merely signed) so its contents — the OIDC id_token plus the
# user's identity claims (email/uid/gid/groups/roles) — are unreadable to anyone who obtains the cookie
# (Finding 4b). Key derived from SESSION_SECRET; rotating it invalidates live sessions (users re-login).
_session_fernet = Fernet(base64.urlsafe_b64encode(
    hashlib.sha256(("fex-session:" + (SESSION_SECRET or "")).encode()).digest()))

# CSRF stays a signed (not encrypted) token — it carries no secret, only an unguessable value to match.
csrf_serializer    = URLSafeTimedSerializer(CSRF_SECRET,    salt="csrf")



# ---------------------------------------------------------------------------

# Session helpers

# ---------------------------------------------------------------------------



SESSION_COOKIE  = "fex_session"



CSRF_COOKIE     = "fex_csrf"



SESSION_MAX_AGE = SESSION_TTL_H * 3600





def create_session_cookie(user_info: dict) -> str:



    return _session_fernet.encrypt(json.dumps(user_info).encode()).decode()





def read_session(request: Request) -> Optional[dict]:



    token = request.cookies.get(SESSION_COOKIE)



    if not token:



        return None

    try:



        data = json.loads(_session_fernet.decrypt(token.encode(), ttl=SESSION_MAX_AGE))



        return data

    except (InvalidToken, ValueError):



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



        # Double-submit-cookie pattern requires the cookie and form values

        # to match -- otherwise any validly-signed token (e.g. an attacker's

        # own, obtained by loading the login page) passes for anyone.

        return secrets.compare_digest(cookie_token, form_token)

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
