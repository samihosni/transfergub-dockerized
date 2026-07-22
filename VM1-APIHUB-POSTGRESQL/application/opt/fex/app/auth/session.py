import secrets

from typing import Optional



from fastapi import Request, Depends, HTTPException

from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired



from app.config import SESSION_SECRET, CSRF_SECRET, SESSION_TTL_H



# ---------------------------------------------------------------------------

# Serializers

# ---------------------------------------------------------------------------



session_serializer = URLSafeTimedSerializer(SESSION_SECRET, salt="session")



csrf_serializer    = URLSafeTimedSerializer(CSRF_SECRET,    salt="csrf")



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
