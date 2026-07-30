import os



# ---------------------------------------------------------------------------

# Config

# ---------------------------------------------------------------------------



def _require_env(name: str) -> str:

    """Fail loudly at startup if a security-sensitive setting isn't set,

    instead of silently falling back to a placeholder value that would

    let anyone who's read the source forge sessions / connect to the DB."""

    val = os.getenv(name)

    if not val:

        raise RuntimeError(

            f"Required environment variable {name} is not set. "

            f"Refusing to start with a hardcoded default for a security-sensitive setting."

        )

    return val





POSTGRES_DSN     = _require_env("POSTGRES_DSN")

PG_DSN_SYNC      = POSTGRES_DSN  # sync (psycopg2) connection string for local_authenticate









DATAMOVER_URL    = os.getenv("DATAMOVER_URL",    "http://10.202.148.174:9443")



DATAMOVER_BASE   = os.getenv("DATAMOVER_BASE_URL","https://datamover.odendemo.data")



# AD_DOMAIN is just the identity domain used to form user_id (user@domain).
# The app makes NO AD/LDAP connection — the directory lives behind the IdP.



AD_DOMAIN        = os.getenv("AD_DOMAIN",        "int.oden2.com")






SESSION_SECRET   = _require_env("SESSION_SECRET")



CSRF_SECRET      = _require_env("CSRF_SECRET")



SESSION_TTL_H    = int(os.getenv("SESSION_TTL_H","8"))



LOG_LEVEL        = os.getenv("LOG_LEVEL",        "info")



LUSTRE_BASE      = os.getenv("LUSTRE_BASE",      "/mnt/remote_tmp")

# ---------------------------------------------------------------------------
# Storage explorer — setuid lister (ACL-enforced) + mount config
# ---------------------------------------------------------------------------
def _split_paths(raw: str) -> list:
    return [p.strip().rstrip("/") for p in (raw or "").replace("\n", ",").split(",") if p.strip()]

# Lustre + NFS mounts the explorer surfaces (env-configurable; dev defaults).
LUSTRE_MOUNTS      = _split_paths(os.getenv("FEX_LUSTRE_MOUNTS", "")) or [LUSTRE_BASE]
NFS_MOUNTS         = _split_paths(os.getenv("FEX_NFS_MOUNTS", ""))
# The NFS mount holding per-user 0700 homes (each <mount>/<username>).
NFS_HOME_MOUNT     = os.getenv("FEX_NFS_HOME_MOUNT", "/home").rstrip("/")

# The privileged setuid lister — serves listings/reads/writes AS the user, so
# the kernel enforces ACLs. The app NEVER overrides ACLs (DOC-211 HLD Amt-02).
STORAGE_BROKER_URL     = os.getenv("STORAGE_BROKER_URL", "").rstrip("/")
BROKER_SECRET      = os.getenv("FEX_STORAGE_BROKER_SECRET", "")
NFS_ENABLED        = bool(STORAGE_BROKER_URL and BROKER_SECRET)

# Dev remap: the StarFish mock collapses all Lustre volumes onto LUSTRE_BASE;
# prod leaves this empty and /<volume>/<rel> is already the real mount path.
LUSTRE_LISTER_ROOT = os.getenv("FEX_LUSTRE_LISTER_ROOT", LUSTRE_BASE).rstrip("/")
LISTER_MOUNTS      = [os.path.normpath(m) for m in (NFS_MOUNTS + LUSTRE_MOUNTS)]

# ── Feature flags ───────────────────────────────────────────────────────────
# Partner-initiated share change-requests + the VCC review/approval queue. Turn
# off (FEX_SHARE_REQUESTS_ENABLED=false) to hide the whole request/approval flow
# from both portals and refuse the endpoints — without removing the feature. Does
# NOT affect the gated-upload pipeline (that's a separate feature).
SHARE_REQUESTS_ENABLED = os.getenv("FEX_SHARE_REQUESTS_ENABLED", "true").strip().lower() \
    not in ("0", "false", "no", "off")

# TransferHUB app-passwords: a per-share secret WE issue (shared, or per-recipient) as an alternative
# to the recipient's directory password on the mount/CLI/SFTP channels. Turn off
# (FEX_APP_PASSWORDS_ENABLED=false) to offer ONLY directory sign-in — the app-password modes vanish
# from the share editor and the API refuses them. Identity/setuid is unchanged either way; this only
# governs how a recipient proves who they are on the non-browser channels.
APP_PASSWORDS_ENABLED = os.getenv("FEX_APP_PASSWORDS_ENABLED", "true").strip().lower() \
    not in ("0", "false", "no", "off")

# Folder quota for R/W shares' incoming/ directory (the only writable location). A partner's uploads
# are confined to incoming/; this caps that folder's total size. Enforced in software (an application
# folder quota) at the root-run promote choke point plus a pre-check at upload time — the dev Lustre
# stand-in has no kernel project-quota support (see docker-compose lustre stand-in). This is the GLOBAL
# DEFAULT in bytes; a per-share txhub_shares.incoming_quota_bytes overrides it (NULL there = inherit
# this default). 0 = unlimited. Example: FEX_INCOMING_QUOTA_DEFAULT_BYTES=2147483648 for a 2 GiB default.
INCOMING_QUOTA_DEFAULT_BYTES = int(os.getenv("FEX_INCOMING_QUOTA_DEFAULT_BYTES", "0"))



# ---------------------------------------------------------------------------

# OAuth / OIDC SSO 

# ---------------------------------------------------------------------------



OAUTH_CLIENT_ID      = _require_env("OAUTH_CLIENT_ID")

OAUTH_CLIENT_SECRET  = _require_env("OAUTH_CLIENT_SECRET")

OAUTH_REDIRECT_URI   = _require_env("OAUTH_REDIRECT_URI")







OAUTH_SCOPES         = os.getenv("OAUTH_SCOPES", "openid profile email")







# Prefer discovery; only set the three manual endpoints if the provider

# has no .well-known/openid-configuration.

OAUTH_DISCOVERY_URL  = os.getenv("OAUTH_DISCOVERY_URL", "")

OAUTH_AUTHORIZE_URL  = os.getenv("OAUTH_AUTHORIZE_URL", "")

OAUTH_TOKEN_URL      = os.getenv("OAUTH_TOKEN_URL", "")

OAUTH_JWKS_URL       = os.getenv("OAUTH_JWKS_URL", "")



OAUTH_EXPECTED_ISSUER = _require_env("OAUTH_EXPECTED_ISSUER")



SESSION_MIDDLEWARE_SECRET = _require_env("SESSION_MIDDLEWARE_SECRET")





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





# AD secondary group CN → Platform Role



GROUP_ROLE_MAP = {



    "hpe-access": "VCC_USER",

    "za-access": "ZA_USER",   # ZA researchers/engineers

    # 3rd-party partners: per-partner AD groups grp-3pp-<partner>. Listed here for the
    # recipient-picker suggestions; role resolution also has a grp-3pp-* prefix rule
    # (see auth/roles.py) so onboarding a new partner needs no code change.
    "grp-3pp-thales":      "3P_USER",
    "grp-3pp-saab":        "3P_USER",
    "grp-3pp-bosch":       "3P_USER",
    "grp-3pp-continental": "3P_USER",
    "grp-3pp-zf":          "3P_USER",
    "grp-3pp-magna":       "3P_USER",
    "grp-3pp-denso":       "3P_USER",



}







# Primary GID → Platform Role



PRIMARY_GID_ROLE_MAP = {



    50000: "VCC_USER",  # hpe-access

    50001: "ZA_USER",   # za-access



}



# Specific UID → Platform Role

UID_ROLE_MAP = {

    23046: "VCC_USER",  # bouchmel

    23047: "ZA_USER",   # elhosni

}
