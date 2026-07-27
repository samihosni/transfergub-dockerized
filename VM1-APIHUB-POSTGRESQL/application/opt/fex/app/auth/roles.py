"""
app/auth/roles.py

Platform-role resolution from the OIDC token's group membership.

Works against BOTH token shapes:
  * real Nexus DA: `memberOf` = array of full AD DNs, e.g.
    "CN=grp-morpheus-users,OU=Groups,OU=HPE,DC=int,DC=oden2,DC=com"
  * dev Keycloak: `memberOf` = bare names / group paths, e.g. "hpe-access".
The CN is parsed out and matched against GROUP_ROLE_MAP in app.config.

The app makes no directory connection — identity and authorization both come
from the validated token. uid/gid are an optional dev-only fallback; real
Nexus DA tokens carry neither.
"""
import re
from app.config import GROUP_ROLE_MAP, PRIMARY_GID_ROLE_MAP, UID_ROLE_MAP

# First CN in an AD-style DN ("CN=grp-x,OU=Groups,...").
_CN_RE = re.compile(r"(?:^|,)\s*cn=([^,]+)", re.IGNORECASE)


def group_name(value: str) -> str:
    """Bare, lowercased group name from a claim value that may be a full AD DN,
    a Keycloak group path ('/x'), or already bare."""
    v = str(value).strip()
    m = _CN_RE.search(v)
    name = m.group(1) if m else v.lstrip("/")
    return name.split("@")[0].strip().lower()


def resolve_roles_from_claims(groups, uid=None, gid=None) -> list:
    """Map token group membership -> platform roles. `groups` is the memberOf
    (or groups) claim. uid/gid are an optional dev-only fallback."""
    roles: list = []
    for g in groups or []:
        name = group_name(g)
        # Any 3rd-party partner group (AD convention grp-3pp-<partner>) -> 3P_USER, so a new
        # partner is a directory change, not a code change. Explicit map still wins for the rest.
        role = GROUP_ROLE_MAP.get(name) or ("3P_USER" if name.startswith("grp-3pp-") else None)
        if role and role not in roles:
            roles.append(role)

    if gid is not None and gid in PRIMARY_GID_ROLE_MAP and PRIMARY_GID_ROLE_MAP[gid] not in roles:
        roles.append(PRIMARY_GID_ROLE_MAP[gid])
    if uid is not None and uid in UID_ROLE_MAP and UID_ROLE_MAP[uid] not in roles:
        roles.append(UID_ROLE_MAP[uid])

    return roles
