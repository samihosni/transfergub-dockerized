"""
app/oauth.py

OAuth/OIDC SSO for FEX -- the only login path, for both portals. All users come
from the directory via Keycloak's LDAP federation -- internal users AND 3rd-party
partners (a per-partner AD group grp-3pp-<partner> -> 3P_USER). The callback enforces
the portal boundary (3P via the external portal, internal users via the internal
portal) using the X-Source header the frontends set.

Replaces the old Kerberos/SPNEGO flow (app/sso.py). Authentication happens
against the org's OAuth/OIDC provider (Nexus DA in prod; a local Keycloak in
the docker dev stack).

OAuth2-native identity + roles: once the id_token is validated we take the
username from `preferred_username` and derive the platform roles from the
token's own claims -- `groups` (bare group names) plus `uidNumber`/`gidNumber`
-- via resolve_roles_from_claims(). There is NO direct AD/LDAP connection from
the app any more; the directory is only reachable behind the IdP (Keycloak
federates it). "prove who you are" AND "what you're allowed to do" both come
from the token.

-----------------------------------------------------------------------------
PIP REQUIREMENT:
    pip install authlib httpx

REQUIRED ENV VARS:

    OAUTH_CLIENT_ID          - issued when the app is registered with the IdP
    OAUTH_CLIENT_SECRET      - issued alongside the client id
    OAUTH_REDIRECT_URI       - must be registered with the provider, e.g.
                               https://localhost:9443/action/oauth/callback
    OAUTH_SCOPES             - space-separated, default "openid profile email"

    Either:
      OAUTH_DISCOVERY_URL    - the provider's .well-known/openid-configuration
    Or, if the browser and this backend reach the IdP at different hostnames
    (e.g. a containerized app on a compose network), the three endpoints
    directly -- authorize public, token/jwks on the backchannel:
      OAUTH_AUTHORIZE_URL
      OAUTH_TOKEN_URL
      OAUTH_JWKS_URL

    OAUTH_EXPECTED_ISSUER    - value to check the token's "iss" claim against

The IdP must emit `groups`, `uidNumber` and `gidNumber` claims (Keycloak does
in the dev stack; confirm Nexus DA does in prod).

Designed to fail gracefully: if OAuth env vars aren't configured yet, this
router returns a clean 503 and logs the reason -- it never lets an exception
escape and take down the request, and never affects any other route.
"""

import os
import secrets

from authlib.integrations.starlette_client import OAuth
from authlib.jose.errors import JoseError
from fastapi import APIRouter, Request, Response
from fastapi.responses import RedirectResponse

from app.config import AD_DOMAIN
from app import audit
from app.auth.roles import resolve_roles_from_claims, group_name
from app.auth.session import (
    create_session_cookie,
    create_csrf_token,
    get_source,
    SESSION_COOKIE,
    CSRF_COOKIE,
    SESSION_MAX_AGE,
)
from app.logging_conf import log


async def _audit_login_denied(request, username, reason):
    """Best-effort audit of a rejected login (these return a Response rather than
    raising, so the central 401/403 denial auditor never sees them)."""
    try:
        await audit.record("login", category=audit.AUTH, outcome="denied",
                           actor=username, source=get_source(request),
                           ip=audit.client_ip(request), detail={"reason": reason})
    except Exception:
        pass

router = APIRouter(prefix="/action/oauth", tags=["oauth"])

OAUTH_CLIENT_ID = os.getenv("OAUTH_CLIENT_ID", "")
OAUTH_CLIENT_SECRET = os.getenv("OAUTH_CLIENT_SECRET", "")
OAUTH_REDIRECT_URI = os.getenv("OAUTH_REDIRECT_URI", "")
OAUTH_REDIRECT_URI_EXTERNAL = os.getenv("OAUTH_REDIRECT_URI_EXTERNAL", "")
OAUTH_SCOPES = os.getenv("OAUTH_SCOPES", "openid profile email")

OAUTH_DISCOVERY_URL = os.getenv("OAUTH_DISCOVERY_URL", "")
OAUTH_AUTHORIZE_URL = os.getenv("OAUTH_AUTHORIZE_URL", "")
OAUTH_TOKEN_URL = os.getenv("OAUTH_TOKEN_URL", "")
OAUTH_JWKS_URL = os.getenv("OAUTH_JWKS_URL", "")

OAUTH_EXPECTED_ISSUER = os.getenv("OAUTH_EXPECTED_ISSUER", "")

# State/nonce cookie -- short-lived, protects the redirect round trip only.
# Separate from the app's real session cookie.
_OAUTH_STATE_COOKIE = "fex_oauth_state"


class SsoConfigError(Exception):
    """Raised when OAuth SSO isn't usable yet due to missing/broken local
    config (client id/secret unset, no discovery URL or manual endpoints) --
    distinct from a user's login actually failing."""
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


def _build_oauth_client() -> OAuth:
    """Constructed lazily per-request (config may not be ready at import time,
    and env vars could change between restarts in dev)."""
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


def _map_user_from_claims(username: str, claims: dict) -> dict | None:
    """Build the platform user entirely from the OIDC token claims -- no
    directory query. Roles from the `groups` claim + uidNumber/gidNumber;
    identity from preferred_username / email / name."""
    # Real Nexus DA sends `memberOf` (full AD DNs); dev Keycloak also sends
    # `memberOf`. Fall back to `groups` for any IdP that uses that name.
    groups = claims.get("memberOf") or claims.get("groups") or []
    try:
        uid = int(claims.get("uidNumber", 65534))
    except (TypeError, ValueError):
        uid = 65534
    try:
        gid = int(claims.get("gidNumber", 65534))
    except (TypeError, ValueError):
        gid = 65534

    roles = resolve_roles_from_claims(groups, uid, gid)
    if not roles:
        log.warning("oauth_no_role", username=username, groups=groups, uid=uid, gid=gid)
        return None

    return {
        "user_id": f"{username}@{AD_DOMAIN}",
        "email": claims.get("email", f"{username}@{AD_DOMAIN}"),
        "display_name": claims.get("name", username),
        "roles": roles,
        # Normalized IdP group names (bare CNs, lowercased) — used to match a
        # share link's recipient_groups allow-list. Membership is always read
        # from the caller's own token, never stored per-link.
        "groups": sorted({group_name(g) for g in groups}),
        "uid": uid,
        "gid": gid,
    }


def _redirect_uri(request: Request) -> str:
    """Callback URL for whichever portal started the flow, so the session lands
    back on that portal's origin. Chosen from the X-Source header the frontends
    set (Host can't be used — nginx's $host strips the port). Both URIs are
    registered on the Keycloak client; defaults to the internal one."""
    if get_source(request) == "external" and OAUTH_REDIRECT_URI_EXTERNAL:
        return OAUTH_REDIRECT_URI_EXTERNAL
    return OAUTH_REDIRECT_URI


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
            request, _redirect_uri(request), state=state
        )
        # authlib's default relies on starlette SessionMiddleware to stash
        # state/nonce; we also set our own short-lived cookie as a backstop.
        redirect_resp.set_cookie(
            _OAUTH_STATE_COOKIE, state, httponly=True, secure=True, samesite="lax", max_age=600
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

    # authlib validates the id_token (signature against JWKS, exp/nbf/aud/iss,
    # nonce) as part of authorize_access_token() when the scope includes
    # "openid"; the validated claims are attached at token["userinfo"].
    claims = token.get("userinfo")
    if claims is None:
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

    # Identity = preferred_username (the directory username, e.g. "bouchmel").
    # Keycloak's raw `sub` is a UUID, so it is only a last-resort fallback.
    username = claims.get("preferred_username") or claims.get("sub")
    if not username:
        log.warning("oauth_missing_username_claim")
        return Response(status_code=401, content="SSO login failed (token missing subject).")

    try:
        user_info = _map_user_from_claims(username, claims)
    except Exception as e:
        log.error("oauth_unexpected_mapping_error", error=str(e))
        return Response(status_code=503, content="SSO is temporarily unavailable.")

    if user_info is None:
        await _audit_login_denied(request, username, "no platform role")
        return Response(status_code=403, content="SSO authenticated but no platform role found.")

    # Portal boundary: 3P via the external portal, internal users via internal.
    source = get_source(request)
    is_3p = "3P_USER" in user_info["roles"]
    if is_3p and source != "external":
        log.warning("oauth_wrong_portal", user=user_info["user_id"], source=source)
        await _audit_login_denied(request, username, "3P on internal portal")
        return Response(status_code=403, content="3P users must use the external portal.")
    if not is_3p and source == "external":
        log.warning("oauth_wrong_portal", user=user_info["user_id"], source=source)
        await _audit_login_denied(request, username, "internal on external portal")
        return Response(status_code=403, content="Internal users must use the internal portal.")

    user_info["id_token"] = token.get("id_token")   # kept for RP-initiated logout
    # Fail-closed: an authenticated login is only completed once it is recorded.
    await audit.record("login", category=audit.AUTH, actor=user_info["user_id"],
                       actor_roles=user_info["roles"], source=source,
                       ip=audit.client_ip(request), detail={"email": user_info.get("email")})
    cookie_val = create_session_cookie(user_info)
    csrf_val = create_csrf_token()
    resp = RedirectResponse(url="/index.html", status_code=303)
    resp.delete_cookie(_OAUTH_STATE_COOKIE)
    # secure=True → cookies are never transmitted over cleartext HTTP (defeats SSL-strip capture). The
    # CSRF cookie stays httponly=False by design (the SPA reads it to echo the double-submit token).
    resp.set_cookie(SESSION_COOKIE, cookie_val, httponly=True, secure=True, samesite="lax", max_age=SESSION_MAX_AGE)
    resp.set_cookie(CSRF_COOKIE, csrf_val, httponly=False, secure=True, samesite="lax", max_age=SESSION_MAX_AGE)
    return resp
