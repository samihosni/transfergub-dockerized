"""

app/oauth.py



OAuth/OIDC SSO for FEX -- internal frontend only (see get_source() in

main.py: 3P_USER requires source == "external", so this path is never meant

to serve 3P users).



Replaces the old Kerberos/SPNEGO flow (app/sso.py). Authentication now

happens against the org's OAuth/OIDC provider (issuer seen in sample

tokens: https://da.int.oden2.com/https/api/rest/v3.0/oai). Once the user

is authenticated and we know their username (the `sub` claim), role

resolution is UNCHANGED: we still do a service-account LDAP bind and call

resolve_roles_from_ad_attrs(), exactly like sso.py did. OAuth only replaces

"prove who you are" -- it does not replace "look up what you're allowed

to do".



-----------------------------------------------------------------------------

PIP REQUIREMENT:

    pip install authlib httpx



REQUIRED ENV VARS (get these from whoever administers the OAuth provider

once the app registration exists -- see notes below):



    OAUTH_CLIENT_ID          - issued when app is registered (was e.g.

                                "CA8bFjTDXVEjTO8Thvbl" in the sample token's

                                "aud" claim)

    OAUTH_CLIENT_SECRET       - issued alongside the client id

    OAUTH_REDIRECT_URI        - must be registered with the provider,

                                e.g. https://fex-apihub.int.oden2.com/action/oauth/callback

    OAUTH_SCOPES              - space-separated, default "openid profile email"



    Either:

      OAUTH_DISCOVERY_URL     - the provider's

                                .well-known/openid-configuration URL, if it

                                has one (preferred -- ask the IdP admin)

    Or, if no discovery doc exists, all three of:

      OAUTH_AUTHORIZE_URL

      OAUTH_TOKEN_URL

      OAUTH_JWKS_URL



    OAUTH_EXPECTED_ISSUER     - value to check the token's "iss" claim

                                against, e.g.

                                "https://da.int.oden2.com/https/api/rest/v3.0/oai"



WHAT TO ASK YOUR IDENTITY-PROVIDER ADMIN FOR WHEN REGISTERING THE APP:

  - Register redirect URI: <your FEX base URL>/action/oauth/callback

  - Request scopes: openid profile email (add more only if you need

    additional claims -- memberOf is already present in the sample token,

    but we deliberately ignore it and keep using LDAP, per your existing

    role-resolution design)

  - Ask if a .well-known/openid-configuration discovery URL exists. If not,

    get the three endpoints (authorize/token/jwks) directly.

  - Confirm the token signing algorithm (assume RS256 unless told otherwise)



Designed to fail gracefully, same as the old sso.py: if OAuth env vars

aren't configured yet, this router returns a clean 503 and logs the

reason -- it never lets an exception escape and take down the request,

and it never affects any other route in the app.

"""



import os

import secrets



import ldap

import ldap.filter

from authlib.integrations.starlette_client import OAuth

from authlib.jose.errors import JoseError

from fastapi import APIRouter, Request, Response

from fastapi.responses import RedirectResponse



from app.config import AD_HOST, AD_BASE_DN, AD_DOMAIN

from app.auth.ldap_auth import resolve_roles_from_ad_attrs

from app.auth.session import (

    create_session_cookie,

    create_csrf_token,

    SESSION_COOKIE,

    CSRF_COOKIE,

    SESSION_MAX_AGE,

)

from app.logging_conf import log



router = APIRouter(prefix="/action/oauth", tags=["oauth"])



AD_SERVICE_BIND_DN = os.getenv("AD_SERVICE_BIND_DN", "")

AD_SERVICE_BIND_PASSWORD = os.getenv("AD_SERVICE_BIND_PASSWORD", "")



OAUTH_CLIENT_ID = os.getenv("OAUTH_CLIENT_ID", "")

OAUTH_CLIENT_SECRET = os.getenv("OAUTH_CLIENT_SECRET", "")

OAUTH_REDIRECT_URI = os.getenv("OAUTH_REDIRECT_URI", "")

OAUTH_SCOPES = os.getenv("OAUTH_SCOPES", "openid profile email")



OAUTH_DISCOVERY_URL = os.getenv("OAUTH_DISCOVERY_URL", "")

OAUTH_AUTHORIZE_URL = os.getenv("OAUTH_AUTHORIZE_URL", "")

OAUTH_TOKEN_URL = os.getenv("OAUTH_TOKEN_URL", "")

OAUTH_JWKS_URL = os.getenv("OAUTH_JWKS_URL", "")



OAUTH_EXPECTED_ISSUER = os.getenv("OAUTH_EXPECTED_ISSUER", "")



# State/nonce cookie -- short-lived, used only to protect the redirect

# round trip. Separate from the app's real session cookie.

_OAUTH_STATE_COOKIE = "fex_oauth_state"





class SsoConfigError(Exception):

    """Raised when OAuth SSO isn't usable yet due to missing/broken local

    config (client id/secret unset, no discovery URL or manual endpoints,

    etc.) -- distinct from a user's login actually failing."""

    pass





def _check_oauth_configured() -> None:

    """Cheap pre-flight check so we can return a clear message instead of

    letting authlib throw an opaque error deeper in the stack."""

    if not OAUTH_CLIENT_ID or not OAUTH_CLIENT_SECRET:

        raise SsoConfigError("OAUTH_CLIENT_ID/OAUTH_CLIENT_SECRET not set")

    if not OAUTH_REDIRECT_URI:

        raise SsoConfigError("OAUTH_REDIRECT_URI not set")

    if not OAUTH_DISCOVERY_URL and not (OAUTH_AUTHORIZE_URL and OAUTH_TOKEN_URL and OAUTH_JWKS_URL):

        raise SsoConfigError(

            "no OAUTH_DISCOVERY_URL and not all of "

            "OAUTH_AUTHORIZE_URL/OAUTH_TOKEN_URL/OAUTH_JWKS_URL set"

        )

    if not AD_SERVICE_BIND_DN or not AD_SERVICE_BIND_PASSWORD:

        raise SsoConfigError("AD_SERVICE_BIND_DN/AD_SERVICE_BIND_PASSWORD not set")





def _build_oauth_client() -> OAuth:

    """Constructed lazily per-request (config may not be ready at import

    time, and env vars could change between restarts in dev)."""

    oauth = OAuth()

    register_kwargs = dict(

        name="fex_idp",

        client_id=OAUTH_CLIENT_ID,

        client_secret=OAUTH_CLIENT_SECRET,

        client_kwargs={"scope": OAUTH_SCOPES},

    )

    if OAUTH_DISCOVERY_URL:

        register_kwargs["server_metadata_url"] = OAUTH_DISCOVERY_URL

    else:

        register_kwargs["authorize_url"] = OAUTH_AUTHORIZE_URL

        register_kwargs["access_token_url"] = OAUTH_TOKEN_URL

        register_kwargs["jwks_uri"] = OAUTH_JWKS_URL

    oauth.register(**register_kwargs)

    return oauth





def _lookup_ad_attrs(username: str) -> dict:

    """Service-account LDAP search for the attributes needed to derive

    roles -- unchanged from sso.py."""

    conn = ldap.initialize(AD_HOST)

    conn.set_option(ldap.OPT_REFERRALS, 0)

    conn.set_option(ldap.OPT_PROTOCOL_VERSION, 3)

    conn.set_option(ldap.OPT_NETWORK_TIMEOUT, 10)

    try:

        conn.simple_bind_s(AD_SERVICE_BIND_DN, AD_SERVICE_BIND_PASSWORD)



        search_filter = ldap.filter.filter_format(

            "(&(objectClass=user)(sAMAccountName=%s))", [username]

        )

        results = conn.search_s(

            AD_BASE_DN, ldap.SCOPE_SUBTREE, search_filter,

            ["sAMAccountName", "mail", "memberOf", "displayName", "uidNumber", "gidNumber"],

        )

        if not results:

            return {}



        _, attrs = results[0]

        member_of = [m.decode() for m in attrs.get("memberOf", [])]

        uid = int(attrs.get("uidNumber", [b"65534"])[0].decode())

        gid = int(attrs.get("gidNumber", [b"65534"])[0].decode())

        return {

            "email": attrs.get("mail", [f"{username}@{AD_DOMAIN}".encode()])[0].decode(),

            "display_name": attrs.get("displayName", [username.encode()])[0].decode(),

            "member_of": member_of,

            "uid": uid,

            "gid": gid,

        }

    finally:

        conn.unbind_s()





def _map_username_to_user(username: str) -> dict | None:

    ad_attrs = _lookup_ad_attrs(username)

    if not ad_attrs:

        log.warning("oauth_user_not_found_in_ad", username=username)

        return None



    roles = resolve_roles_from_ad_attrs(ad_attrs["member_of"], ad_attrs["uid"], ad_attrs["gid"])

    if not roles:

        log.warning("oauth_no_role", username=username, groups=ad_attrs["member_of"])

        return None



    return {

        "user_id": f"{username}@{AD_DOMAIN}",

        "email": ad_attrs["email"],

        "display_name": ad_attrs["display_name"],

        "roles": roles,

        "uid": ad_attrs["uid"],

        "gid": ad_attrs["gid"],

    }





@router.get("/login")

async def oauth_login_start(request: Request):

    try:

        _check_oauth_configured()

    except SsoConfigError as e:

        log.error("oauth_not_configured", reason=str(e))

        return Response(status_code=503, content="SSO is not yet configured on this server.")



    try:

        oauth = _build_oauth_client()

        state = secrets.token_urlsafe(24)

        redirect_resp = await oauth.fex_idp.authorize_redirect(

            request, OAUTH_REDIRECT_URI, state=state

        )

        # authlib's default relies on starlette SessionMiddleware to stash

        # state/nonce; we also set our own short-lived cookie as a backstop

        # in case SessionMiddleware isn't configured in main.py.

        redirect_resp.set_cookie(

            _OAUTH_STATE_COOKIE, state, httponly=True, samesite="lax", max_age=600

        )

        return redirect_resp

    except Exception as e:

        log.error("oauth_unexpected_start_error", error=str(e))

        return Response(status_code=503, content="SSO is temporarily unavailable.")





@router.get("/callback")

async def oauth_login_callback(request: Request):

    try:

        _check_oauth_configured()

    except SsoConfigError as e:

        log.error("oauth_not_configured", reason=str(e))

        return Response(status_code=503, content="SSO is not yet configured on this server.")



    cookie_state = request.cookies.get(_OAUTH_STATE_COOKIE)

    query_state = request.query_params.get("state")

    if not cookie_state or not query_state or cookie_state != query_state:

        log.warning("oauth_state_mismatch")

        return Response(status_code=401, content="SSO login failed (state mismatch). Please try again.")



    try:

        oauth = _build_oauth_client()

        token = await oauth.fex_idp.authorize_access_token(request)

    except Exception as e:

        log.warning("oauth_token_exchange_failed", error=str(e))

        return Response(status_code=401, content="SSO login failed (could not exchange code).")



    # authlib already validated the id_token (signature against JWKS,

    # exp/nbf/aud/iss, and nonce) as part of authorize_access_token()

    # above -- that happens automatically when the scope includes

    # "openid". The validated claims are attached at token["userinfo"].

    # Calling parse_id_token() again here would fail: authlib's internal

    # session-stored OAuth state for this exchange is already consumed

    # by that first pass.

    claims = token.get("userinfo")

    if claims is None:

        # Fallback for the rare case automatic parsing didn't populate

        # userinfo -- attempt an explicit parse.

        try:

            claims = await oauth.fex_idp.parse_id_token(request, token)

        except JoseError as e:

            log.warning("oauth_id_token_invalid", error=str(e))

            return Response(status_code=401, content="SSO login failed (invalid token).")

        except Exception as e:

            log.error("oauth_unexpected_validation_error", error=str(e))

            return Response(status_code=503, content="SSO is temporarily unavailable.")



    if OAUTH_EXPECTED_ISSUER and claims.get("iss") != OAUTH_EXPECTED_ISSUER:

        log.warning("oauth_issuer_mismatch", got=claims.get("iss"))

        return Response(status_code=401, content="SSO login failed (unexpected issuer).")



    username = claims.get("sub")

    if not username:

        log.warning("oauth_missing_sub_claim")

        return Response(status_code=401, content="SSO login failed (token missing subject).")



    try:

        user_info = _map_username_to_user(username)

    except ldap.LDAPError as e:

        log.error("oauth_ldap_error", error=str(e))

        return Response(status_code=503, content="SSO is temporarily unavailable (directory lookup failed).")

    except Exception as e:

        log.error("oauth_unexpected_mapping_error", error=str(e))

        return Response(status_code=503, content="SSO is temporarily unavailable.")



    if user_info is None:

        return Response(status_code=403, content="SSO authenticated but no platform role found.")



    cookie_val = create_session_cookie(user_info)

    csrf_val = create_csrf_token()

    resp = RedirectResponse(url="/index.html", status_code=303)

    resp.delete_cookie(_OAUTH_STATE_COOKIE)

    resp.set_cookie(SESSION_COOKIE, cookie_val, httponly=True, samesite="lax", max_age=SESSION_MAX_AGE)

    resp.set_cookie(CSRF_COOKIE, csrf_val, httponly=False, samesite="lax", max_age=SESSION_MAX_AGE)

    return resp
