#!/usr/bin/env bash
# End-to-end smoke test for the FEX docker stack (SSO-only login).
#   cd docker && docker compose up -d --build && ./smoke/smoke-test.sh
# Exercises: SSO (OIDC) login for both an internal user (LDAP-federated) and a
# 3P user (Keycloak-local), token-claims-only role resolution, the portal
# boundary, absence of any password login, file listing, and share-link
# create + download. curl only; -k because of the self-signed demo CA.
set -u

INTERNAL="https://localhost:${FEX_INTERNAL_PORT:-9443}"
EXTERNAL="https://localhost:${FEX_EXTERNAL_PORT:-9444}"
APP_PORT="${FEX_APP_PORT:-8444}"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

PASS=0; FAIL=0; SKIP=0
ok()   { echo "  ✓ $1"; PASS=$((PASS+1)); }
bad()  { echo "  ✗ $1"; FAIL=$((FAIL+1)); }
skip() { echo "  ⊘ $1 — SKIPPED"; SKIP=$((SKIP+1)); }
check(){ if [ "$1" = "$2" ]; then ok "$3"; else bad "$3 (got: $1, want: $2)"; fi; }
has()  { if echo "$2" | grep -q "$1"; then ok "$3"; else bad "$3 (missing: $1)"; fi; }
no()   { if echo "$2" | grep -q "$1"; then bad "$3 (unexpected: $1)"; else ok "$3"; fi; }

# Full OIDC browser code flow through a given portal. Populates cookie jar $1
# and echoes the final callback HTTP code (303 = logged in, 403 = wrong portal).
sso_login() {  # <jar> <portal_base> <user> <pass>
  local J="$1" PORTAL="$2" U="$3" P="$4" AUTH PAGE ACTION CB
  rm -f "$J"
  AUTH=$(curl -sk -c "$J" -o /dev/null -w '%{redirect_url}' "$PORTAL/action/oauth/login")
  PAGE=$(curl -sk -c "$J" -b "$J" "$AUTH")
  ACTION=$(echo "$PAGE" | grep -oE 'action="[^"]*authenticate[^"]*"' | head -1 \
             | sed -e 's/^action="//' -e 's/"$//' -e 's/&amp;/\&/g')
  CB=$(curl -sk -c "$J" -b "$J" -o /dev/null -w '%{redirect_url}' \
         --data-urlencode "username=$U" --data-urlencode "password=$P" \
         --data-urlencode "credentialId=" "$ACTION")
  curl -sk -c "$J" -b "$J" -o /dev/null -w '%{http_code}' "$CB"
}

echo "== 1. portals are SSO-only (no password form)"
IN_HTML=$(curl -sk "$INTERNAL/login.html"); EX_HTML=$(curl -sk "$EXTERNAL/login.html")
has 'Login with SSO' "$IN_HTML" "internal portal offers SSO"
has 'Login with SSO' "$EX_HTML" "external portal offers SSO"
no  'type="password"' "$IN_HTML" "internal portal has no password field"
no  'type="password"' "$EX_HTML" "external portal has no password field"
check "$(curl -sk -o /dev/null -w '%{http_code}' -d 'username=x&password=y' "$INTERNAL/action/login")" 404 "password login route removed (404)"

echo "== 2. internal SSO (bouchmel, LDAP-federated) — roles from token claims"
JB="$TMP/bouchmel.jar"
check "$(sso_login "$JB" "$INTERNAL" bouchmel fexdemo)" 303 "bouchmel logs in via internal SSO"
FB=$(curl -sk -b "$JB" "$INTERNAL/api/files")
has '"user":"bouchmel@int.oden2.com"' "$FB" "identity is the AD username prefix"
has '"roles":\["VCC_USER"\]' "$FB" "VCC_USER resolved from the memberOf claim (no LDAP call)"

echo "== 2b. internal SSO (elhosni, ZA researcher) — za-access -> ZA_USER"
JZ="$TMP/elhosni.jar"
check "$(sso_login "$JZ" "$INTERNAL" elhosni fexdemo)" 303 "elhosni logs in via internal SSO"
has '"roles":\["ZA_USER"\]' "$(curl -sk -b "$JZ" "$INTERNAL/api/files")" "ZA_USER resolved from the za-access group claim"
JP="$TMP/pieles.jar"
check "$(sso_login "$JP" "$INTERNAL" pieles fexdemo)" 303 "pieles (VCC approver, hpe-access) logs in via internal SSO"

echo "== 3. external SSO (3puser, LDAP-federated) — grp-3pp-thales -> 3P_USER"
J3="$TMP/3p.jar"
check "$(sso_login "$J3" "$EXTERNAL" 3puser fexdemo)" 303 "3puser logs in via external SSO"
F3=$(curl -sk -b "$J3" "$EXTERNAL/api/files")
has '"roles":\["3P_USER"\]' "$F3" "3P_USER resolved from the grp-3pp-thales group claim"
has '"tier":"lustre"'       "$F3" "3P root shows browsable storage volumes (to browse & request)"
has '"tier":"nfs"'       "$F3" "3P root also shows the NFS shares (Home + Shared)"
# Regression guard (doc-review Amt-02 finding): browsing INTO a volume must never surface
# TransferHUB's own scaffolding dirs — txhub_quarantine (upload staging) or txhub_shares —
# as pickable source entries, or the "you only see what you can read" story breaks.
VOL3=$(echo "$F3" | grep -oE '"vol":"[^"]+"' | grep -v 'nfs:' | head -1 | sed 's/.*":"//;s/"//')
FZ3=$(curl -sk -b "$J3" "$EXTERNAL/api/files?vol=$(printf %s "$VOL3" | sed 's/ /%20/g')&path=")
has 'public'           "$FZ3" "3P browses into a volume and sees real dirs (e.g. public)"
no  'txhub_quarantine' "$FZ3" "explorer HIDES the quarantine staging dir (never a pickable source)"
no  'txhub_shares'     "$FZ3" "explorer HIDES the txhub share tree from the picker"
# ENFORCEMENT (not just display): even targeting the quarantine path directly, the setuid browse
# runs AS the recipient, and quarantine is root:root 0700 -> permission denied, nothing leaks.
QDIR=$(curl -sk -b "$J3" "$EXTERNAL/api/files?vol=$(printf %s "$VOL3" | sed 's/ /%20/g')&path=txhub_quarantine")
no  '"file_path"' "$QDIR" "recipient browsing the quarantine path directly gets NOTHING (setuid: 0700 root, permission denied)"

echo "== 4. portal boundary + no direct app access"
check "$(sso_login "$TMP/x1.jar" "$INTERNAL" 3puser fexdemo)" 403 "3P refused on the internal portal"
check "$(sso_login "$TMP/x2.jar" "$EXTERNAL" bouchmel fexdemo)" 403 "internal user refused on the external portal"
curl -sk --max-time 3 -o /dev/null "http://localhost:${APP_PORT}/health" 2>/dev/null \
  && bad "apihub app port ${APP_PORT} is reachable from host" \
  || ok "apihub app port not published (no X-Source spoofing)"

echo "== 5. share link create + download (datamover, token-gated)"
CSRF=$(awk '/fex_csrf/{print $7}' "$JB")

# Shares target ORGANISATIONS (named bundles of directory groups), not raw groups. The seeded per-
# partner orgs are 1:1 with a directory group (03-organizations.sql). g2o converts a group-CSV (what
# the recipiency tests express) into the org-id CSV to pass as recipient_orgs, resolving each group to
# the single-group org that bundles it. (Kept bash-3.2 compatible: no associative arrays.)
ORGS_JSON=$(curl -sk -b "$JB" "$INTERNAL/api/orgs")
g2o() { echo "$ORGS_JSON" | python3 -c 'import sys,json
single={o["groups"][0]: o["id"] for o in json.load(sys.stdin).get("orgs",[]) if len(o.get("groups",[]))==1}
print(",".join(str(single[g]) for g in sys.argv[1].split(",") if g in single))' "$1"; }
OID_THALES=$(g2o grp-3pp-thales); OID_SAAB=$(g2o grp-3pp-saab); OID_HPE=$(g2o hpe-access)

# ── Feature gates ──────────────────────────────────────────────────────────
# Skip sections for features turned OFF in this deployment, so a run stays clean. Default: auto-detect
# from the running apihub's /api/files capabilities ($FB). Force explicitly with the env vars:
#   SMOKE_APP_PASSWORDS=1|0   — txhub internal (app-password) auth: §5c-bis/ter(c)/quater/quater-bis
#   SMOKE_SHARE_REQUESTS=1|0  — 3P share change-request/approval lifecycle: §12
echo "$FB" | grep -q '"app_passwords_enabled":true'  && _APPPW_DFLT=1 || _APPPW_DFLT=0
echo "$FB" | grep -q '"share_requests_enabled":true' && _REQ_DFLT=1   || _REQ_DFLT=0
SMOKE_APP_PASSWORDS="${SMOKE_APP_PASSWORDS:-$_APPPW_DFLT}"
SMOKE_SHARE_REQUESTS="${SMOKE_SHARE_REQUESTS:-$_REQ_DFLT}"
APS_ID=""; APR_ID=""; IND_ID=""   # keep the §5c-ter cleanup loop safe under `set -u` when app-pw is gated
# Helpers used by BOTH the (gated) app-password sections and later always-run sections — hoisted here so a
# gated-off section never leaves a later one undefined. (addf/pub are defined in §5c-ter, which always
# runs before setup() is ever called; function bodies bind lazily so the forward reference is fine.)
CSRF3=$(awk '/fex_csrf/{print $7}' "$J3")
jid()   { echo "$1" | grep -oE '"id":[0-9]+' | head -1 | grep -oE '[0-9]+'; }
setup() { addf "$1" /mnt/remote_tmp/public/readme.txt; pub "$1"; }

# Postgres query helper (share_dir lookups, ledger checks) — defined early so any section can use it.
NSPSQL="docker compose exec -T postgres psql -U ${POSTGRES_USER:-fex_api} -d ${POSTGRES_DB:-fexdb} -tAc"
LINK=$(curl -sk -b "$JB" \
  --data-urlencode "file_path=/mnt/remote_tmp/public/readme.txt" \
  --data-urlencode "link_type=https" \
  --data-urlencode "ttl_h=24" \
  --data-urlencode "recipient=3puser@int.oden2.com" \
  --data-urlencode "csrf_token=$CSRF" \
  "$INTERNAL/action/link/new")
has '/dl/' "$LINK" "https link created (world-readable /public file)"
DL_URL=$(echo "$LINK" | grep -oE 'https://[^"]*/dl/[^"]*' | head -1)
has 'public sample on Lustre' "$(curl -sk "$DL_URL")" "/dl served setuid as recipient (3puser reads world-readable file -> 200)"
# recipient (the setuid target whose ACL the download enforces) round-trips.
has '"recipient":"3puser@int.oden2.com"' "$(curl -sk -b "$JB" "$INTERNAL/api/links")" "link recipient round-trips via /api/links"
# a link with no recipient is rejected (recipient is required — no recipient, nothing to serve setuid as).
check "$(curl -sk -b "$JB" -o /dev/null -w '%{http_code}' \
  --data-urlencode "file_path=/mnt/remote_tmp/public/readme.txt" \
  --data-urlencode "link_type=https" --data-urlencode "ttl_h=24" \
  --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/link/new")" 400 "link create without recipient -> 400"

# ── Phase 2: /dl + /dl-archive are served SETUID by the lister, AS the recipient ──
# (no generic bypass; the kernel enforces the RECIPIENT's pre-existing ACL).
# A link to bouchmel's OWN 0700 file, recipient=bouchmel -> he can read it -> 200.
LINK_OWN=$(curl -sk -b "$JB" \
  --data-urlencode "file_path=/home/bouchmel/notes.txt" \
  --data-urlencode "link_type=https" --data-urlencode "ttl_h=24" \
  --data-urlencode "recipient=bouchmel" \
  --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/link/new")
DL_OWN=$(echo "$LINK_OWN" | grep -oE 'https://[^"]*/dl/[^"]*' | head -1)
has 'private notes for bouchmel' "$(curl -sk "$DL_OWN")" "/dl to a 0700 file the recipient CAN read -> 200 (setuid)"
# KEY: same private file, but recipient=3puser who CANNOT read bouchmel's 0700 home.
# Serve-as-owner would return 200; serve-as-recipient returns 403. Proves the model.
LINK_DENY=$(curl -sk -b "$JB" \
  --data-urlencode "file_path=/home/bouchmel/notes.txt" \
  --data-urlencode "link_type=https" --data-urlencode "ttl_h=24" \
  --data-urlencode "recipient=3puser@int.oden2.com" \
  --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/link/new")
DL_DENY=$(echo "$LINK_DENY" | grep -oE 'https://[^"]*/dl/[^"]*' | head -1)
check "$(curl -sk -o /dev/null -w '%{http_code}' "$DL_DENY")" 403 "ACL: /dl to a file the RECIPIENT cannot read -> 403 (no bypass, NOT served-as-owner)"
# Folder archive: /dl-archive streams a tar.gz built setuid as the recipient.
LINK_TAR=$(curl -sk -b "$JB" \
  --data-urlencode "file_path=/mnt/remote_tmp/public" \
  --data-urlencode "link_type=https-tar" --data-urlencode "ttl_h=24" \
  --data-urlencode "recipient=3puser@int.oden2.com" \
  --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/link/new")
TAR_URL=$(echo "$LINK_TAR" | grep -oE 'https://[^"]*/dl-archive/[^"]*' | head -1)
has 'readme.txt' "$(curl -sk "$TAR_URL" | tar -tzf - 2>/dev/null)" "/dl-archive streams a setuid tar.gz of the folder"

# ── Phase 3: /dav WebDAV — authenticated via SSSD, served SETUID by the lister ──
# Native mounts can't do OAuth2, so /dav authenticates HTTP Basic against the
# directory (pam_sss -> SSSD -> OpenLDAP over StartTLS) and checks recipiency;
# then the lister drops to the recipient before touching the filesystem. The URL
# token is only a selector now — useless without valid directory creds.
WDAV=$(curl -sk -b "$JB" \
  --data-urlencode "file_path=/mnt/remote_tmp/public" \
  --data-urlencode "link_type=webdav" --data-urlencode "ttl_h=24" \
  --data-urlencode "recipient=3puser@int.oden2.com" \
  --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/link/new")
DAV_URL=$(echo "$WDAV" | grep -oE 'https://[^"]*/dav/[^"]*' | head -1); DAV_URL="${DAV_URL%/}"
DAVU="-u 3puser:fexdemo"   # the recipient's directory credentials
# --- SSSD auth gate ---------------------------------------------------------
check "$(curl -sk -o /dev/null -w '%{http_code}' -X PROPFIND -H 'Depth: 1' "$DAV_URL/")" 401 "WebDAV without directory creds -> 401 (SSSD auth required, no token bypass)"
has 'WWW-Authenticate: Basic' "$(curl -sk -D - -o /dev/null -X PROPFIND "$DAV_URL/")" "WebDAV 401 carries a Basic challenge so native clients prompt"
check "$(curl -sk -o /dev/null -w '%{http_code}' -X PROPFIND -u 3puser:wrongpass "$DAV_URL/")" 401 "WebDAV with a wrong directory password -> 401 (verified against the directory)"
check "$(curl -sk -o /dev/null -w '%{http_code}' -X PROPFIND -u elhosni:fexdemo "$DAV_URL/")" 403 "WebDAV valid creds but NOT a recipient -> 403"
# --- authenticated as the recipient ----------------------------------------
has 'DAV: 1, 2' "$(curl -sk -X OPTIONS -D - -o /dev/null $DAVU "$DAV_URL/")" "WebDAV OPTIONS (authenticated) advertises DAV capability"
check "$(curl -sk -o /dev/null -w '%{http_code}' -X PROPFIND -H 'Depth: 1' $DAVU "$DAV_URL/")" 207 "WebDAV PROPFIND (recipient creds) -> 207 Multi-Status (setuid)"
has 'readme.txt' "$(curl -sk -X PROPFIND -H 'Depth: 1' $DAVU "$DAV_URL/")" "WebDAV PROPFIND lists readable entries of the share"
has 'public sample on Lustre' "$(curl -sk $DAVU "$DAV_URL/readme.txt")" "WebDAV GET a file -> 200 (setuid read)"
# ACL negative: a WebDAV link to bouchmel's 0700 home, recipient=3puser who cannot read it.
# 3puser authenticates + is the named recipient, but the kernel denies the read.
WDAV_DENY=$(curl -sk -b "$JB" \
  --data-urlencode "file_path=/home/bouchmel" \
  --data-urlencode "link_type=webdav" --data-urlencode "ttl_h=24" \
  --data-urlencode "recipient=3puser@int.oden2.com" \
  --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/link/new")
DAV_DENY=$(echo "$WDAV_DENY" | grep -oE 'https://[^"]*/dav/[^"]*' | head -1); DAV_DENY="${DAV_DENY%/}"
check "$(curl -sk -o /dev/null -w '%{http_code}' -X PROPFIND -H 'Depth: 1' $DAVU "$DAV_DENY/")" 403 "ACL: WebDAV PROPFIND of a folder the RECIPIENT cannot read -> 403 (setuid, no bypass)"

echo "== 5c-bis. per-share WebDAV auth mode: app-passwords (same directory login, our secret)"
if [ "$SMOKE_APP_PASSWORDS" = "1" ]; then
DAVBASE="https://localhost:${FEX_DATAMOVER_PORT:-9445}/dav"
# --- app_password + SHARED: one secret for the whole share, returned once at create ---
APS=$(curl -sk -b "$JB" --data-urlencode "name=AppPw shared" --data-urlencode "recipient_orgs=$OID_THALES" \
  --data-urlencode "volume=/fz21" --data-urlencode "webdav_auth_mode=app_password" \
  --data-urlencode "webdav_pw_scope=shared" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/new")
has '"webdav_password"' "$APS" "app_password+shared: share returns a one-time secret at creation"
APS_ID=$(echo "$APS" | grep -oE '"id":[0-9]+' | head -1 | grep -oE '[0-9]+')
APS_PW=$(echo "$APS" | grep -oE '"webdav_password":"[^"]+"' | sed 's/.*":"//;s/"//')
curl -sk -b "$JB" -o /dev/null --data-urlencode "paths=/mnt/remote_tmp/public/readme.txt" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$APS_ID/add"
APS_TOK=$(curl -sk -b "$JB" --data-urlencode "ttl_h=24" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$APS_ID/send" | grep -oE '"token":"[^"]+"' | sed 's/.*":"//;s/"//')
check "$(curl -sk -o /dev/null -w '%{http_code}' -X PROPFIND -H 'Depth: 1' -u "3puser:$APS_PW" "$DAVBASE/$APS_TOK/")" 207 "app_password+shared: recipient mounts with the shared secret -> 207 (setuid)"
check "$(curl -sk -o /dev/null -w '%{http_code}' -X PROPFIND -H 'Depth: 1' -u "3puser:wrongsecret" "$DAVBASE/$APS_TOK/")" 401 "app_password+shared: a wrong secret -> 401"
check "$(curl -sk -o /dev/null -w '%{http_code}' -X PROPFIND -H 'Depth: 1' -u "3puser:fexdemo" "$DAVBASE/$APS_TOK/")" 401 "app_password share: the DIRECTORY password does NOT work (only the issued secret)"
# The shared secret is RECIPIENT-VIEWABLE (read-only, kept encrypted) but only a curator can ROTATE it.
APS_REVEAL=$(curl -sk -b "$J3" "$EXTERNAL/action/share/$APS_ID/shared-webdav-password" | grep -oE '"webdav_password":"[^"]+"' | sed 's/.*":"//;s/"//')
check "$APS_REVEAL" "$APS_PW" "app_password+shared: a RECIPIENT reveals the shared secret in their own portal (matches the minted one)"
check "$(curl -sk -b "$JZ" -o /dev/null -w '%{http_code}' "$INTERNAL/action/share/$APS_ID/shared-webdav-password")" 403 "app_password+shared: a NON-recipient (authenticated, not on the share) cannot reveal the shared secret (403)"
check "$(curl -sk -b "$J3" -o /dev/null -w '%{http_code}' -X POST --data-urlencode "csrf_token=$(awk '/fex_csrf/{print $7}' "$J3")" "$EXTERNAL/action/share/$APS_ID/webdav-secret")" 403 "app_password+shared: a recipient CANNOT rotate the shared secret (403, curator-only)"
APS_PW2=$(curl -sk -b "$JB" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$APS_ID/webdav-secret" | grep -oE '"webdav_password":"[^"]+"' | sed 's/.*":"//;s/"//')
APS_REVEAL2=$(curl -sk -b "$J3" "$EXTERNAL/action/share/$APS_ID/shared-webdav-password" | grep -oE '"webdav_password":"[^"]+"' | sed 's/.*":"//;s/"//')
check "$APS_REVEAL2" "$APS_PW2" "app_password+shared: after the curator rotates, the recipient reveals the NEW secret"
no "$APS_PW" "$APS_REVEAL2" "app_password+shared: the rotated reveal is no longer the old secret"
# --- app_password + PER_RECIPIENT: each recipient self-issues their own secret ---
APR=$(curl -sk -b "$JB" --data-urlencode "name=AppPw peruser" --data-urlencode "recipient_orgs=$OID_THALES" \
  --data-urlencode "volume=/fz21" --data-urlencode "webdav_auth_mode=app_password" \
  --data-urlencode "webdav_pw_scope=per_recipient" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/new")
no '"webdav_password"' "$APR" "app_password+per_recipient: NO shared secret minted at creation"
APR_ID=$(echo "$APR" | grep -oE '"id":[0-9]+' | head -1 | grep -oE '[0-9]+')
curl -sk -b "$JB" -o /dev/null --data-urlencode "paths=/mnt/remote_tmp/public/readme.txt" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$APR_ID/add"
APR_TOK=$(curl -sk -b "$JB" --data-urlencode "ttl_h=24" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$APR_ID/send" | grep -oE '"token":"[^"]+"' | sed 's/.*":"//;s/"//')
check "$(curl -sk -o /dev/null -w '%{http_code}' -X PROPFIND -H 'Depth: 1' -u "3puser:anything" "$DAVBASE/$APR_TOK/")" 401 "app_password+per_recipient: no mount before the recipient issues a secret"
# 3puser self-issues their own WebDAV password from the portal (external session).
CSRF3=$(awk '/fex_csrf/{print $7}' "$J3")
MYPW=$(curl -sk -b "$J3" --data-urlencode "csrf_token=$CSRF3" "$EXTERNAL/action/share/$APR_ID/my-webdav-password" | grep -oE '"webdav_password":"[^"]+"' | sed 's/.*":"//;s/"//')
check "$(curl -sk -o /dev/null -w '%{http_code}' -X PROPFIND -H 'Depth: 1' -u "3puser:$MYPW" "$DAVBASE/$APR_TOK/")" 207 "app_password+per_recipient: recipient mounts with their SELF-ISSUED secret -> 207"
check "$(curl -sk -o /dev/null -w '%{http_code}' -X PROPFIND -H 'Depth: 1' -u "3puser:$APS_PW" "$DAVBASE/$APR_TOK/")" 401 "app_password: another share's secret does NOT work here -> 401"
# Boundary: the shared-secret reveal endpoint refuses a share that isn't shared-scope (this one is per-user).
check "$(curl -sk -b "$J3" -o /dev/null -w '%{http_code}' "$EXTERNAL/action/share/$APR_ID/shared-webdav-password")" 400 "shared-secret reveal on a per-user (non-shared) share -> 400"

else
  skip "5c-bis WebDAV app-password auth (FEX_APP_PASSWORDS_ENABLED off)"
fi

echo "== 5c-ter. per-share HTTPS direct-download auth (independent of WebDAV; single file + archive)"
DMBASE="https://localhost:${FEX_DATAMOVER_PORT:-9445}"
mkshare() { curl -sk -b "$JB" "$@" --data-urlencode "recipient_orgs=$OID_THALES" --data-urlencode "volume=/fz21" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/new"; }
addf()   { curl -sk -b "$JB" -o /dev/null --data-urlencode "paths=$2" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$1/add"; }
pub()    { curl -sk -b "$JB" --data-urlencode "ttl_h=24" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$1/send" | grep -oE '"token":"[^"]+"' | sed 's/.*":"//;s/"//'; }
# (a) https_auth_mode = sssd (directory password). 'off' is the default, so enable it.
HS=$(mkshare --data-urlencode "name=HttpsDL sssd" --data-urlencode "https_auth_mode=sssd")
HS_ID=$(echo "$HS" | grep -oE '"id":[0-9]+' | head -1 | grep -oE '[0-9]+')
addf "$HS_ID" /mnt/remote_tmp/public/readme.txt; addf "$HS_ID" /mnt/remote_tmp/public
HS_TOK=$(pub "$HS_ID")
has 'public sample on Lustre' "$(curl -sk -u 3puser:fexdemo "$DMBASE/share-file/$HS_TOK?path=readme.txt")" "HTTPS single-file download (sssd) served setuid -> content"
check "$(curl -sk -o /dev/null -w '%{http_code}' "$DMBASE/share-file/$HS_TOK?path=readme.txt")" 401 "HTTPS download without creds -> 401 (auth required)"
check "$(curl -sk -o /dev/null -w '%{http_code}' -u 3puser:wrongpass "$DMBASE/share-file/$HS_TOK?path=readme.txt")" 401 "HTTPS download wrong directory password -> 401"
check "$(curl -sk -o /dev/null -w '%{http_code}' -u elhosni:fexdemo "$DMBASE/share-file/$HS_TOK?path=readme.txt")" 403 "HTTPS download valid creds but NOT a recipient -> 403"
ZMAGIC=$(curl -sk -u 3puser:fexdemo "$DMBASE/share-archive/$HS_TOK?item=readme.txt&item=public&fmt=zip" | head -c2)
[ "$ZMAGIC" = "PK" ] && ok "HTTPS multi-select archive (folder + file) streams a zip" || bad "HTTPS archive not a zip (got: $ZMAGIC)"
# (b) direct HTTPS disabled by default (portal-only)
HOFF_ID=$(mkshare --data-urlencode "name=HttpsDL off" | grep -oE '"id":[0-9]+' | head -1 | grep -oE '[0-9]+')
addf "$HOFF_ID" /mnt/remote_tmp/public/readme.txt; HOFF_TOK=$(pub "$HOFF_ID")
check "$(curl -sk -o /dev/null -w '%{http_code}' -u 3puser:fexdemo "$DMBASE/share-file/$HOFF_TOK?path=readme.txt")" 403 "HTTPS download disabled by default (https_auth_mode=off) -> 403"
if [ "$SMOKE_APP_PASSWORDS" = "1" ]; then
# (c) INDEPENDENCE: WebDAV=sssd (default), HTTPS=app_password+shared on the SAME share
IND=$(mkshare --data-urlencode "name=Indep wdav-sssd https-apppw" --data-urlencode "https_auth_mode=app_password" --data-urlencode "https_pw_scope=shared")
IND_ID=$(echo "$IND" | grep -oE '"id":[0-9]+' | head -1 | grep -oE '[0-9]+')
IND_PW=$(echo "$IND" | grep -oE '"webdav_password":"[^"]+"' | sed 's/.*":"//;s/"//')
has '"webdav_password"' "$IND" "app_password+shared on HTTPS mints the (cross-channel) shared secret at create"
addf "$IND_ID" /mnt/remote_tmp/public/readme.txt; IND_TOK=$(pub "$IND_ID")
check "$(curl -sk -o /dev/null -w '%{http_code}' -X PROPFIND -H 'Depth: 1' -u 3puser:fexdemo "$DMBASE/dav/$IND_TOK/")" 207 "independence: WebDAV still uses the DIRECTORY password (sssd) -> 207"
check "$(curl -sk -o /dev/null -w '%{http_code}' -u "3puser:$IND_PW" "$DMBASE/share-file/$IND_TOK?path=readme.txt")" 200 "independence: HTTPS uses the APP-PASSWORD -> 200"
check "$(curl -sk -o /dev/null -w '%{http_code}' -u 3puser:fexdemo "$DMBASE/share-file/$IND_TOK?path=readme.txt")" 401 "independence: directory password does NOT work on the HTTPS app-password channel -> 401"
check "$(curl -sk -o /dev/null -w '%{http_code}' -X PROPFIND -H 'Depth: 1' -u "3puser:$IND_PW" "$DMBASE/dav/$IND_TOK/")" 401 "independence: the HTTPS app-password does NOT work for WebDAV (sssd) -> 401"
else
  skip "5c-ter HTTPS app-password independence (FEX_APP_PASSWORDS_ENABLED off)"
fi
# Clean up the §5c-bis / §5c-ter feature-test shares so they don't pile up in the demo list.
for sid in "$APS_ID" "$APR_ID" "$HS_ID" "$HOFF_ID" "$IND_ID"; do
  [ -n "$sid" ] && curl -sk -b "$JB" -o /dev/null --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$sid/delete"
done

echo "== 5c-quater. HTTPS auth-profile matrix (shared, per-user, cross-channel, post-creation /auth)"
if [ "$SMOKE_APP_PASSWORDS" = "1" ]; then
CSRF3=$(awk '/fex_csrf/{print $7}' "$J3"); Q_IDS=()
jid()   { echo "$1" | grep -oE '"id":[0-9]+' | head -1 | grep -oE '[0-9]+'; }          # id from create JSON
jpw()   { local s="${1:-$(cat)}"; echo "$s" | grep -oE '"webdav_password":"[^"]+"' | sed 's/.*":"//;s/"//'; }  # secret from an arg OR piped stdin
setup() { addf "$1" /mnt/remote_tmp/public/readme.txt; pub "$1"; }                    # add a file + publish -> token
myhttps() { curl -sk -b "$J3" --data-urlencode "csrf_token=$CSRF3" "$EXTERNAL/action/share/$1/my-webdav-password" | jpw; }  # recipient self-issue
# --- Profile: HTTPS = TransferHUB (shared) ---
HAS=$(mkshare --data-urlencode "name=Q https shared" --data-urlencode "https_auth_mode=app_password" --data-urlencode "https_pw_scope=shared")
HAS_ID=$(jid "$HAS"); HAS_PW=$(jpw "$HAS"); Q_IDS+=("$HAS_ID"); HAS_TOK=$(setup "$HAS_ID")
has '"webdav_password"' "$HAS" "profile HTTPS shared: secret minted at create"
check "$(curl -sk -o /dev/null -w '%{http_code}' -u "3puser:$HAS_PW" "$DMBASE/share-file/$HAS_TOK?path=readme.txt")" 200 "profile HTTPS shared: shared secret downloads -> 200"
check "$(curl -sk -o /dev/null -w '%{http_code}' -u "3puser:wrong"    "$DMBASE/share-file/$HAS_TOK?path=readme.txt")" 401 "profile HTTPS shared: wrong secret -> 401"
check "$(curl -sk -o /dev/null -w '%{http_code}' -u "3puser:fexdemo"  "$DMBASE/share-file/$HAS_TOK?path=readme.txt")" 401 "profile HTTPS shared: directory password does NOT work -> 401"
# --- Profile: HTTPS = TransferHUB (per user) ---
HAP=$(mkshare --data-urlencode "name=Q https peruser" --data-urlencode "https_auth_mode=app_password" --data-urlencode "https_pw_scope=per_recipient")
HAP_ID=$(jid "$HAP"); Q_IDS+=("$HAP_ID"); HAP_TOK=$(setup "$HAP_ID")
no '"webdav_password"' "$HAP" "profile HTTPS per-user: NO shared secret at create"
check "$(curl -sk -o /dev/null -w '%{http_code}' -u "3puser:x" "$DMBASE/share-file/$HAP_TOK?path=readme.txt")" 401 "profile HTTPS per-user: no download before self-issue -> 401"
HAP_PW=$(myhttps "$HAP_ID")
check "$(curl -sk -o /dev/null -w '%{http_code}' -u "3puser:$HAP_PW" "$DMBASE/share-file/$HAP_TOK?path=readme.txt")" 200 "profile HTTPS per-user: self-issued secret downloads -> 200"
check "$(curl -sk -o /dev/null -w '%{http_code}' -u "3puser:$HAS_PW" "$DMBASE/share-file/$HAP_TOK?path=readme.txt")" 401 "profile HTTPS per-user: a different share's secret -> 401"
# --- Cross-channel: ONE shared secret authenticates BOTH WebDAV and HTTPS ---
XS=$(mkshare --data-urlencode "name=Q xchan shared" --data-urlencode "webdav_auth_mode=app_password" --data-urlencode "webdav_pw_scope=shared" --data-urlencode "https_auth_mode=app_password" --data-urlencode "https_pw_scope=shared")
XS_ID=$(jid "$XS"); XS_PW=$(jpw "$XS"); Q_IDS+=("$XS_ID"); XS_TOK=$(setup "$XS_ID")
check "$(curl -sk -o /dev/null -w '%{http_code}' -X PROPFIND -H 'Depth: 1' -u "3puser:$XS_PW" "$DMBASE/dav/$XS_TOK/")" 207 "cross-channel shared: the one secret mounts WebDAV -> 207"
check "$(curl -sk -o /dev/null -w '%{http_code}' -u "3puser:$XS_PW" "$DMBASE/share-file/$XS_TOK?path=readme.txt")" 200 "cross-channel shared: the SAME secret downloads over HTTPS -> 200"
# --- Cross-channel: ONE self-issued per-user secret authenticates BOTH ---
XP=$(mkshare --data-urlencode "name=Q xchan peruser" --data-urlencode "webdav_auth_mode=app_password" --data-urlencode "webdav_pw_scope=per_recipient" --data-urlencode "https_auth_mode=app_password" --data-urlencode "https_pw_scope=per_recipient")
XP_ID=$(jid "$XP"); Q_IDS+=("$XP_ID"); XP_TOK=$(setup "$XP_ID"); XP_PW=$(myhttps "$XP_ID")
check "$(curl -sk -o /dev/null -w '%{http_code}' -X PROPFIND -H 'Depth: 1' -u "3puser:$XP_PW" "$DMBASE/dav/$XP_TOK/")" 207 "cross-channel per-user: one self-issued secret mounts WebDAV -> 207"
check "$(curl -sk -o /dev/null -w '%{http_code}' -u "3puser:$XP_PW" "$DMBASE/share-file/$XP_TOK?path=readme.txt")" 200 "cross-channel per-user: the SAME self-issued secret downloads over HTTPS -> 200"
# --- Post-creation change via /auth: off -> sssd -> app_password(shared) ---
CH_ID=$(jid "$(mkshare --data-urlencode "name=Q auth change")"); Q_IDS+=("$CH_ID"); CH_TOK=$(setup "$CH_ID")
check "$(curl -sk -o /dev/null -w '%{http_code}' -u "3puser:fexdemo" "$DMBASE/share-file/$CH_TOK?path=readme.txt")" 403 "/auth change: HTTPS off by default -> 403"
curl -sk -b "$JB" -o /dev/null --data-urlencode "webdav_auth_mode=sssd" --data-urlencode "https_auth_mode=sssd" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$CH_ID/auth"
check "$(curl -sk -o /dev/null -w '%{http_code}' -u "3puser:fexdemo" "$DMBASE/share-file/$CH_TOK?path=readme.txt")" 200 "/auth change: enabling HTTPS=sssd flips 403 -> 200"
CHPW=$(curl -sk -b "$JB" --data-urlencode "webdav_auth_mode=sssd" --data-urlencode "https_auth_mode=app_password" --data-urlencode "https_pw_scope=shared" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$CH_ID/auth" | jpw)
[ -n "$CHPW" ] && ok "/auth change: switching HTTPS to app_password(shared) mints a fresh secret" || bad "/auth change did not mint a secret"
check "$(curl -sk -o /dev/null -w '%{http_code}' -u "3puser:$CHPW"   "$DMBASE/share-file/$CH_TOK?path=readme.txt")" 200 "/auth change: the new shared secret works over HTTPS -> 200"
check "$(curl -sk -o /dev/null -w '%{http_code}' -u "3puser:fexdemo" "$DMBASE/share-file/$CH_TOK?path=readme.txt")" 401 "/auth change: directory password no longer works once HTTPS=app_password -> 401"
# --- WebDAV disabled (off), HTTPS still on ---
WOFF=$(mkshare --data-urlencode "name=Q webdav off" --data-urlencode "webdav_auth_mode=off" --data-urlencode "https_auth_mode=sssd")
WOFF_ID=$(jid "$WOFF"); Q_IDS+=("$WOFF_ID"); WOFF_TOK=$(setup "$WOFF_ID")
check "$(curl -sk -o /dev/null -w '%{http_code}' -X PROPFIND -H 'Depth: 1' -u 3puser:fexdemo "$DMBASE/dav/$WOFF_TOK/")" 403 "webdav off: a mount attempt -> 403 (WebDAV disabled)"
check "$(curl -sk -o /dev/null -w '%{http_code}' -u 3puser:fexdemo "$DMBASE/share-file/$WOFF_TOK?path=readme.txt")" 200 "webdav off but HTTPS on: the HTTPS download still works -> 200"
# Clean up the profile-matrix shares so they don't clutter the demo list.
for qid in "${Q_IDS[@]}"; do curl -sk -b "$JB" -o /dev/null --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$qid/delete"; done

else
  skip "5c-quater HTTPS app-password matrix (FEX_APP_PASSWORDS_ENABLED off)"
fi

echo "== 5c-quater-bis. rotate shared secret + reset per-user password (the OLD secret stops working)"
if [ "$SMOKE_APP_PASSWORDS" = "1" ]; then
# Rotate a SHARED TransferHUB password (VCC-only): the old secret must stop working, the new one work.
ROT=$(mkshare --data-urlencode "name=PW rotate shared" --data-urlencode "webdav_auth_mode=app_password" --data-urlencode "webdav_pw_scope=shared")
ROT_ID=$(jid "$ROT"); ROT_PW1=$(jpw "$ROT"); ROT_TOK=$(setup "$ROT_ID")
check "$(curl -sk -o /dev/null -w '%{http_code}' -X PROPFIND -H 'Depth: 1' -u "3puser:$ROT_PW1" "$DAVBASE/$ROT_TOK/")" 207 "shared secret mounts before rotate -> 207"
ROT_PW2=$(curl -sk -b "$JB" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$ROT_ID/webdav-secret" | jpw)
{ [ -n "$ROT_PW2" ] && [ "$ROT_PW2" != "$ROT_PW1" ]; } && ok "rotate mints a NEW shared secret" || bad "rotate did not mint a new shared secret"
check "$(curl -sk -o /dev/null -w '%{http_code}' -X PROPFIND -H 'Depth: 1' -u "3puser:$ROT_PW2" "$DAVBASE/$ROT_TOK/")" 207 "the rotated shared secret mounts -> 207"
check "$(curl -sk -o /dev/null -w '%{http_code}' -X PROPFIND -H 'Depth: 1' -u "3puser:$ROT_PW1" "$DAVBASE/$ROT_TOK/")" 401 "the OLD shared secret no longer mounts after rotate -> 401"
# Reset a PER-USER TransferHUB password (recipient self-service): old stops, new works, others unaffected.
RST=$(mkshare --data-urlencode "name=PW reset peruser" --data-urlencode "webdav_auth_mode=app_password" --data-urlencode "webdav_pw_scope=per_recipient")
RST_ID=$(jid "$RST"); RST_TOK=$(setup "$RST_ID")
RST_PW1=$(curl -sk -b "$J3" -X POST --data-urlencode "csrf_token=$CSRF3" "$EXTERNAL/action/share/$RST_ID/my-webdav-password" | jpw)
check "$(curl -sk -o /dev/null -w '%{http_code}' -X PROPFIND -H 'Depth: 1' -u "3puser:$RST_PW1" "$DAVBASE/$RST_TOK/")" 207 "self-issued per-user secret mounts -> 207"
RST_PW2=$(curl -sk -b "$J3" -X POST --data-urlencode "csrf_token=$CSRF3" "$EXTERNAL/action/share/$RST_ID/my-webdav-password" | jpw)
{ [ -n "$RST_PW2" ] && [ "$RST_PW2" != "$RST_PW1" ]; } && ok "reset mints a NEW per-user secret" || bad "reset did not mint a new per-user secret"
check "$(curl -sk -o /dev/null -w '%{http_code}' -X PROPFIND -H 'Depth: 1' -u "3puser:$RST_PW2" "$DAVBASE/$RST_TOK/")" 207 "the reset per-user secret mounts -> 207"
check "$(curl -sk -o /dev/null -w '%{http_code}' -X PROPFIND -H 'Depth: 1' -u "3puser:$RST_PW1" "$DAVBASE/$RST_TOK/")" 401 "the OLD per-user secret no longer mounts after reset -> 401"
for id in "$ROT_ID" "$RST_ID"; do curl -sk -b "$JB" -o /dev/null --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$id/delete"; done

else
  skip "5c-quater-bis app-password rotate/reset (FEX_APP_PASSWORDS_ENABLED off)"
fi

echo "== 5c-quinquies. gated uploads (R/W shares): quarantine -> AV scan -> approve -> promote"
UPLD="$TMP/upl"; mkdir -p "$UPLD"
printf 'Acme partner contribution.\n' > "$UPLD/clean.txt"
printf '%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > "$UPLD/eicar.txt"
upid() { echo "$1" | grep -oE '"upload_id":[0-9]+' | grep -oE '[0-9]+'; }
# R/W share, published, HTTPS=sssd so the recipient can download promoted files
RW=$(mkshare --data-urlencode "name=RW inbox" --data-urlencode "access_mode=rw" --data-urlencode "https_auth_mode=sssd")
RW_ID=$(jid "$RW"); RW_TOK=$(setup "$RW_ID")
# A R/W share provisions an incoming/ drop folder (the ONLY writable location) with the recipient ACL.
RW_DIR=$($NSPSQL "SELECT share_dir FROM txhub_shares WHERE id=$RW_ID")
has 'group:grp-3pp-thales' "$(docker compose exec -T storage-broker getfacl -p "$RW_DIR/incoming" 2>/dev/null)" "R/W share has an incoming/ folder carrying the recipient ACL"
# portal upload: path is a subfolder WITHIN incoming/ (auto-scoped there)
CU=$(curl -sk -b "$J3" -F "file=@$UPLD/clean.txt" -F "path=reports" -F "csrf_token=$CSRF3" "$EXTERNAL/action/share/$RW_ID/upload")
has '"status":"pending"' "$CU" "clean upload -> quarantined + scanned clean -> pending review"
has '"file":"incoming/reports/clean.txt"' "$CU" "portal upload is confined to incoming/ (reported dest)"
CU_ID=$(upid "$CU")
check "$(curl -sk -o /dev/null -w '%{http_code}' -u 3puser:fexdemo "$DMBASE/share-file/$RW_TOK?path=incoming/reports/clean.txt")" 404 "a pending upload is NOT in the share yet (not downloadable)"
EU=$(curl -sk -b "$J3" -F "file=@$UPLD/eicar.txt" -F "path=" -F "csrf_token=$CSRF3" "$EXTERNAL/action/share/$RW_ID/upload")
has '"status":"infected"' "$EU" "EICAR test-virus upload -> scanner flags infected (auto-discarded)"
has 'Eicar' "$EU" "the AV engine reports the EICAR signature"
has 'incoming/reports/clean.txt' "$(curl -sk -b "$JB" "$INTERNAL/api/uploads")" "internal upload queue shows the pending contribution (under incoming/)"
has '"status":"approved"' "$(curl -sk -b "$JB" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/upload/$CU_ID/approve")" "VCC approves -> lister promotes it into the share"
has 'Acme partner contribution' "$(curl -sk -u 3puser:fexdemo "$DMBASE/share-file/$RW_TOK?path=incoming/reports/clean.txt")" "promoted file is now downloadable by the recipient (served setuid)"
# add-only: a colliding upload can't overwrite the promoted/curated file
CU2=$(curl -sk -b "$J3" -F "file=@$UPLD/clean.txt" -F "path=reports" -F "csrf_token=$CSRF3" "$EXTERNAL/action/share/$RW_ID/upload"); CU2_ID=$(upid "$CU2")
check "$(curl -sk -o /dev/null -w '%{http_code}' -b "$JB" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/upload/$CU2_ID/approve")" 409 "add-only: approving a colliding path -> 409 (never overwrites existing content)"
has '"status":"rejected"' "$(curl -sk -b "$JB" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/upload/$CU2_ID/reject")" "VCC can reject an upload (quarantine discarded)"
# R/O shares refuse uploads; non-recipients refused
RO_ID=$(jid "$(mkshare --data-urlencode "name=RO noupload")")
RO_DIR=$($NSPSQL "SELECT share_dir FROM txhub_shares WHERE id=$RO_ID")
docker compose exec -T storage-broker test -d "$RO_DIR/incoming" && bad "R/O share should NOT have an incoming/ folder" || ok "R/O share has NO incoming/ folder (uploads are off)"
check "$(curl -sk -o /dev/null -w '%{http_code}' -b "$J3" -F "file=@$UPLD/clean.txt" -F "path=" -F "csrf_token=$CSRF3" "$EXTERNAL/action/share/$RO_ID/upload")" 403 "R/O share refuses uploads -> 403"
# Flipping a share to R/W provisions its incoming/ folder on demand (idempotent).
curl -sk -b "$JB" -o /dev/null --data-urlencode "access_mode=rw" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$RO_ID/access-mode"
docker compose exec -T storage-broker test -d "$RO_DIR/incoming" && ok "flipping a share to R/W creates its incoming/ folder" || bad "flip to R/W did not create incoming/"
JSB="$TMP/saab-up.jar"; sso_login "$JSB" "$EXTERNAL" saabuser fexdemo >/dev/null; CSRFSB=$(awk '/fex_csrf/{print $7}' "$JSB")
check "$(curl -sk -o /dev/null -w '%{http_code}' -b "$JSB" -F "file=@$UPLD/clean.txt" -F "path=" -F "csrf_token=$CSRFSB" "$EXTERNAL/action/share/$RW_ID/upload")" 403 "a non-recipient cannot upload to a R/W share -> 403"
for qid in "$RW_ID" "$RO_ID"; do curl -sk -b "$JB" -o /dev/null --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$qid/delete"; done

echo "== 5c-quinquies-b. incoming/ folder quota (R/W shares): ingest pre-check + root promote guard"
# clean.txt is 27 bytes. Land two uploads pending under a generous cap, then tighten the cap below
# their combined size so the authoritative root promote guard has to refuse the second one.
RWQ_ID=$(jid "$(mkshare --data-urlencode "name=RW quota" --data-urlencode "access_mode=rw" --data-urlencode "https_auth_mode=sssd")")
RWQ_TOK=$(setup "$RWQ_ID")
curl -sk -b "$JB" -o /dev/null --data-urlencode "quota_bytes=100" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$RWQ_ID/quota"
QA=$(curl -sk -b "$J3" -F "file=@$UPLD/clean.txt" -F "path=a" -F "csrf_token=$CSRF3" "$EXTERNAL/action/share/$RWQ_ID/upload"); QA_ID=$(upid "$QA")
QB=$(curl -sk -b "$J3" -F "file=@$UPLD/clean.txt" -F "path=b" -F "csrf_token=$CSRF3" "$EXTERNAL/action/share/$RWQ_ID/upload"); QB_ID=$(upid "$QB")
has '"status":"pending"' "$QA" "under-quota upload -> pending (fits the 100-byte cap)"
has '"status":"pending"' "$QB" "second upload -> pending (2x27B still under the 100B cap)"
# Tighten the cap to 40 bytes: one 27B file fits, two do not.
curl -sk -b "$JB" -o /dev/null --data-urlencode "quota_bytes=40" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$RWQ_ID/quota"
has '"status":"approved"' "$(curl -sk -b "$JB" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/upload/$QA_ID/approve")" "first file promotes into incoming/ (27B <= 40B cap)"
check "$(curl -sk -o /dev/null -w '%{http_code}' -b "$JB" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/upload/$QB_ID/approve")" 507 "promote guard: approving the second file would exceed the cap -> 507 (bytes stay in quarantine)"
check "$(curl -sk -o /dev/null -w '%{http_code}' -b "$J3" -F "file=@$UPLD/clean.txt" -F "path=c" -F "csrf_token=$CSRF3" "$EXTERNAL/action/share/$RWQ_ID/upload")" 507 "ingest pre-check: an over-quota contribution is refused up front -> 507 (never quarantined)"
SG=$(curl -sk -b "$JB" "$INTERNAL/api/share/$RWQ_ID")
has '"effective_quota_bytes":40' "$SG" "share detail reports the effective 40-byte cap"
has '"incoming_used_bytes":27'   "$SG" "share detail reports live incoming/ usage (one promoted 27B file)"
has '"incoming_quota_bytes"'     "$(curl -sk -b "$JB" "$INTERNAL/api/shares")" "the shares list surfaces incoming_quota_bytes"
# Lifting the cap (0 = unlimited) lets contributions flow again.
curl -sk -b "$JB" -o /dev/null --data-urlencode "quota_bytes=0" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$RWQ_ID/quota"
has '"status":"pending"' "$(curl -sk -b "$J3" -F "file=@$UPLD/clean.txt" -F "path=c" -F "csrf_token=$CSRF3" "$EXTERNAL/action/share/$RWQ_ID/upload")" "raising the cap to 0 (unlimited) lets uploads resume"
curl -sk -b "$JB" -o /dev/null --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$RWQ_ID/delete"

echo "== 5c-sexies. upload channels: WebDAV PUT (mount) + CLI (curl -T) — both gated"
RWC_ID=$(jid "$(mkshare --data-urlencode "name=RW channels" --data-urlencode "access_mode=rw" --data-urlencode "webdav_auth_mode=sssd" --data-urlencode "https_auth_mode=sssd")")
RWC_TOK=$(setup "$RWC_ID")
pendid() { curl -sk -b "$JB" "$INTERNAL/api/uploads" | python3 -c 'import sys,json,os
for u in json.load(sys.stdin)["uploads"]:
 if u["file"]==os.environ["F"] and u["status"]=="pending": print(u["id"]); break'; }
# WebDAV PUT (a mount drag-drop is diverted to quarantine, not written into the share) — must target incoming/
has '"status":"pending"' "$(curl -sk -u 3puser:fexdemo -T "$UPLD/clean.txt" "$DMBASE/dav/$RWC_TOK/incoming/dav.txt")" "WebDAV PUT into incoming/ -> quarantined + scanned -> pending"
# CLI upload (curl -T over the https channel)
has '"status":"pending"' "$(curl -sk -u 3puser:fexdemo -T "$UPLD/clean.txt" "$DMBASE/share-upload/$RWC_TOK/incoming/cli.txt")" "CLI upload (curl -T) into incoming/ -> pending"
# A write OUTSIDE incoming/ is refused on both explicit-path channels (the whole point of the feature).
check "$(curl -sk -o /dev/null -w '%{http_code}' -u 3puser:fexdemo -T "$UPLD/clean.txt" "$DMBASE/dav/$RWC_TOK/reports/nope.txt")" 403 "WebDAV PUT OUTSIDE incoming/ -> 403 (writes confined to incoming/)"
check "$(curl -sk -o /dev/null -w '%{http_code}' -u 3puser:fexdemo -T "$UPLD/clean.txt" "$DMBASE/share-upload/$RWC_TOK/reports/nope.txt")" 403 "CLI upload OUTSIDE incoming/ -> 403 (writes confined to incoming/)"
# approve both, then the recipient can download the promoted contributions
curl -sk -b "$JB" -o /dev/null --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/upload/$(F=incoming/dav.txt pendid)/approve"
curl -sk -b "$JB" -o /dev/null --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/upload/$(F=incoming/cli.txt pendid)/approve"
has 'Acme partner' "$(curl -sk -u 3puser:fexdemo "$DMBASE/share-file/$RWC_TOK?path=incoming/dav.txt")" "WebDAV-uploaded file is downloadable after approval (setuid)"
has 'Acme partner' "$(curl -sk -u 3puser:fexdemo "$DMBASE/share-file/$RWC_TOK?path=incoming/cli.txt")" "CLI-uploaded file is downloadable after approval (setuid)"
# R/O shares refuse both write channels; non-recipients refused
ROC_ID=$(jid "$(mkshare --data-urlencode "name=RO channels" --data-urlencode "webdav_auth_mode=sssd" --data-urlencode "https_auth_mode=sssd")"); ROC_TOK=$(setup "$ROC_ID")
check "$(curl -sk -o /dev/null -w '%{http_code}' -u 3puser:fexdemo -T "$UPLD/clean.txt" "$DMBASE/dav/$ROC_TOK/x.txt")" 403 "WebDAV PUT to a R/O share -> 403"
check "$(curl -sk -o /dev/null -w '%{http_code}' -u 3puser:fexdemo -T "$UPLD/clean.txt" "$DMBASE/share-upload/$ROC_TOK/x.txt")" 403 "CLI upload to a R/O share -> 403"
check "$(curl -sk -o /dev/null -w '%{http_code}' -u saabuser:fexdemo -T "$UPLD/clean.txt" "$DMBASE/share-upload/$RWC_TOK/x.txt")" 403 "a non-recipient cannot upload (CLI) -> 403 (auth gate)"
for qid in "$RWC_ID" "$ROC_ID"; do curl -sk -b "$JB" -o /dev/null --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$qid/delete"; done

echo "== 5d. group / multi-user authenticated links (login-required, setuid AS the caller)"
# A single named user stays a copyable BEARER link (served as that user, no login).
BEAR=$(curl -sk -b "$JB" \
  --data-urlencode "file_path=/mnt/remote_tmp/public/readme.txt" --data-urlencode "link_type=https" \
  --data-urlencode "ttl_h=24" --data-urlencode "recipient_users=3puser@int.oden2.com" \
  --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/link/new")
has '"authenticated":false' "$BEAR" "single-user link stays a bearer link"
has '/dl/'                  "$BEAR" "single-user bearer link carries a copyable datamover URL"
# A GROUP link is authenticated: no copyable URL; recipients find it in their portal.
GRP=$(curl -sk -b "$JB" \
  --data-urlencode "file_path=/mnt/remote_tmp/public/readme.txt" --data-urlencode "link_type=https" \
  --data-urlencode "ttl_h=24" --data-urlencode "recipient_groups=grp-3pp-thales" \
  --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/link/new")
has '"authenticated":true' "$GRP" "group link is authenticated (login required)"
has '"link":null'          "$GRP" "group link returns no copyable URL"
# The member discovers it in their portal and downloads SETUID as themselves.
SL=$(curl -sk -b "$J3" "$EXTERNAL/api/shared-links")
has 'readme.txt'     "$SL" "group member sees the shared link in their portal"
has 'group:grp-3pp-thales' "$SL" "shared link records it was shared via the group"
GTOK=$(echo "$SL" | grep -oE '"token":"[^"]+"' | head -1 | sed 's/.*":"//;s/"//')
has 'public sample on Lustre' "$(curl -sk -b "$J3" "$EXTERNAL/action/link/download?token=$GTOK")" "group member downloads — served setuid as themselves (200)"
# A NON-member (elhosni: not in grp-3pp-thales, not named) sees nothing and is refused.
no  "$GTOK" "$(curl -sk -b "$JZ" "$INTERNAL/api/shared-links")" "non-member does NOT see the group link"
check "$(curl -sk -b "$JZ" -o /dev/null -w '%{http_code}' "$INTERNAL/action/link/download?token=$GTOK")" 403 "non-member is refused the download (403)"
# >1 named user is also authenticated (classification only).
MULTI=$(curl -sk -b "$JB" \
  --data-urlencode "file_path=/mnt/remote_tmp/public/readme.txt" --data-urlencode "link_type=https" \
  --data-urlencode "ttl_h=24" --data-urlencode "recipient_users=3puser@int.oden2.com,elhosni" \
  --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/link/new")
has '"authenticated":true' "$MULTI" "multi-user (>1) link is authenticated"
# KEY: group membership is NOT an access grant. Share a 0700 file the member cannot read
# with their group -> they SEE it but the setuid download still 403s (kernel decides).
curl -sk -b "$JB" --data-urlencode "file_path=/home/bouchmel/notes.txt" --data-urlencode "link_type=https" \
  --data-urlencode "ttl_h=24" --data-urlencode "recipient_groups=grp-3pp-thales" \
  --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/link/new" >/dev/null
PTOK=$(curl -sk -b "$J3" "$EXTERNAL/api/shared-links" | grep -oE '"token":"[^"]+"' | head -1 | sed 's/.*":"//;s/"//')
check "$(curl -sk -b "$J3" -o /dev/null -w '%{http_code}' "$EXTERNAL/action/link/download?token=$PTOK")" 403 "ACL RESPECTED: a group member who cannot read the file still 403s (membership != grant)"
# Guards.
check "$(curl -sk -b "$JB" -o /dev/null -w '%{http_code}' --data-urlencode "file_path=/mnt/remote_tmp/public/readme.txt" --data-urlencode "link_type=https" --data-urlencode "ttl_h=24" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/link/new")" 400 "link with no recipient user or group -> 400"
check "$(curl -sk -b "$JB" -o /dev/null -w '%{http_code}' --data-urlencode "file_path=/mnt/remote_tmp/public/readme.txt" --data-urlencode "link_type=webdav" --data-urlencode "ttl_h=24" --data-urlencode "recipient_groups=grp-3pp-thales" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/link/new")" 400 "group link with non-HTTPS type -> 400 (v1 restriction)"

echo "== 5e. txhub hardlink shares (zero-copy shares; ACL pre-check enforces Amt-02)"
TXPSQL="docker compose exec -T postgres psql -U ${POSTGRES_USER:-fex_api} -d ${POSTGRES_DB:-fexdb} -tA -c"
# A file the recipients CAN read -> hardlinked into <vol>/txhub_shares/<id>/, served setuid as the member.
TXA=$(curl -sk -b "$JB" \
  --data-urlencode "file_path=/mnt/remote_tmp/public/readme.txt" --data-urlencode "link_type=https" \
  --data-urlencode "ttl_h=24" --data-urlencode "recipient_groups=grp-3pp-thales" \
  --data-urlencode "txhub=1" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/link/new")
has '"status":"success"' "$TXA" "txhub group link created for a readable file"
TXNS=$($TXPSQL "SELECT share_dir FROM links WHERE txhub_backed ORDER BY id DESC LIMIT 1")
has '/txhub_shares/'          "$TXNS" "share is delivered from a <vol>/txhub_shares/<id> share"
has 'group:grp-3pp-thales:r-x' "$(docker compose exec -T storage-broker getfacl "$TXNS" 2>/dev/null)" "share-dir ACL grants the recipient group r-x (discovery gate)"
TXTOK=$(curl -sk -b "$J3" "$EXTERNAL/api/shared-links" | grep -oE '"token":"[^"]+"' | head -1 | sed 's/.*":"//;s/"//')
has 'public sample on Lustre' "$(curl -sk -b "$J3" "$EXTERNAL/action/link/download?token=$TXTOK")" "group member downloads the shared file, served setuid as themselves (200)"
# non-member of the link is refused even though the file is world-readable (link membership gate).
check "$(curl -sk -b "$JZ" -o /dev/null -w '%{http_code}' "$INTERNAL/action/link/download?token=$TXTOK")" 403 "non-recipient is refused the shared download (403)"
# AMT-02 PROOF: a 0644 file shut behind a 0700 dir — the recipients CANNOT read it at its real path.
# The hardlink would bypass the directory protection, so create is REFUSED (nothing is hardlinked).
TXB=$(curl -sk -b "$JB" \
  --data-urlencode "file_path=/mnt/remote_tmp/bouchmel_dir/notes.txt" --data-urlencode "link_type=https" \
  --data-urlencode "ttl_h=24" --data-urlencode "recipient_groups=grp-3pp-thales" \
  --data-urlencode "txhub=1" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/link/new")
no  '"status":"success"'    "$TXB" "ACL PRE-CHECK: cannot txhub-share a file the recipients can't read"
has 'cannot read the source' "$TXB" "refusal states the Amt-02 reason (no directory-traversal bypass)"
# revoke reaps the share; the SOURCE file survives (only the extra hardlink name is removed).
TXLID=$($TXPSQL "SELECT id FROM links WHERE share_dir='$TXNS'")
curl -sk -b "$JB" -o /dev/null --data-urlencode "link_id=$TXLID" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/link/revoke"
docker compose exec -T storage-broker sh -c "test ! -e '$TXNS'" && ok "revoke reaped the share dir" || bad "share dir still present after revoke"
docker compose exec -T storage-broker sh -c "test -e /mnt/remote_tmp/public/readme.txt" && ok "source file survived the reap (inode lives on)" || bad "source file gone after reap"
# reaper sweep: an EXPIRED txhub link is cleaned up by the background task (dev interval ~20s).
TXC=$(curl -sk -b "$JB" \
  --data-urlencode "file_path=/mnt/remote_tmp/public/readme.txt" --data-urlencode "link_type=https" \
  --data-urlencode "ttl_h=24" --data-urlencode "recipient_groups=grp-3pp-thales" \
  --data-urlencode "txhub=1" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/link/new")
TXNS2=$($TXPSQL "SELECT share_dir FROM links WHERE txhub_backed ORDER BY id DESC LIMIT 1")
$TXPSQL "UPDATE links SET expires_at=now()-interval '1 hour' WHERE share_dir='$TXNS2'" >/dev/null
sleep 30
docker compose exec -T storage-broker sh -c "test ! -e '$TXNS2'" && ok "reaper swept an expired txhub share" || bad "expired share not swept by the reaper"

echo "== 5f. first-class shares (create → add → share → delete; ACL pre-check on add)"
NSR=$(curl -sk -b "$JB" --data-urlencode "name=Acme Q3" --data-urlencode "recipient_orgs=$OID_THALES" \
  --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/new")
has '"status":"success"' "$NSR" "share created (empty, group recipient)"
NSID=$(echo "$NSR" | grep -oE '"id":[0-9]+' | head -1 | grep -oE '[0-9]+')
# Add a readable file + a 0700-shut file -> only the readable one is hardlinked (Amt-02 on ADD).
NSADD=$(curl -sk -b "$JB" --data-urlencode "paths=/mnt/remote_tmp/public/readme.txt" \
  --data-urlencode "paths=/mnt/remote_tmp/bouchmel_dir/notes.txt" \
  --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$NSID/add")
has '"added":1'      "$NSADD" "add: the readable file is hardlinked"
has 'notes.txt'      "$NSADD" "add: the unreadable file is skipped (ACL pre-check on add)"
NSDIR=$($NSPSQL "SELECT share_dir FROM txhub_shares WHERE id=$NSID")
has 'group:grp-3pp-thales:r-x' "$(docker compose exec -T storage-broker getfacl "$NSDIR" 2>/dev/null)" "share dir grants the recipient group r-x"
has 'user:bouchmel:r-x'  "$(docker compose exec -T storage-broker getfacl "$NSDIR" 2>/dev/null)" "share dir grants the OWNER browse (r-x), separate from recipients"
has 'readme.txt' "$(curl -sk -b "$JB" "$INTERNAL/api/share/$NSID")" "owner can list the share contents"
# Adding a FOLDER puts it in as a named subfolder (not its contents spilled into the share root).
curl -sk -b "$JB" -o /dev/null --data-urlencode "paths=/mnt/remote_tmp/public" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$NSID/add"
has '"name":"public"' "$(curl -sk -b "$JB" "$INTERNAL/api/share/$NSID")" "a folder is added as a named subfolder (distinct entry)"
# A different VCC/ZA cannot manage someone else's share.
# Team view: another INTERNAL user (elhosni/ZA) sees the share in the all-shares list and may manage it.
has 'Acme Q3' "$(curl -sk -b "$JZ" "$INTERNAL/api/shares")" "team view: another internal user sees the share in the all-shares list"
check "$(curl -sk -b "$JZ" -o /dev/null -w '%{http_code}' "$INTERNAL/api/share/$NSID")" 200 "team view: another internal user can OPEN a share they didn't create (200)"
# The role boundary still holds: a 3rd-party (external) user cannot manage shares.
check "$(curl -sk -b "$J3" -o /dev/null -w '%{http_code}' --data-urlencode "csrf_token=$(awk '/fex_csrf/{print $7}' "$J3")" "$INTERNAL/action/share/$NSID/delete")" 403 "a 3rd-party user cannot manage shares (403, role-gated)"
has 'success' "$(curl -sk -b "$JB" --data-urlencode "ttl_h=24" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$NSID/send")" "share mints a link"
# Delete reaps the share; the SOURCE file survives (only the hardlink name removed).
curl -sk -b "$JB" -o /dev/null --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$NSID/delete"
docker compose exec -T storage-broker sh -c "test ! -e '$NSDIR'" && ok "delete reaped the share dir" || bad "share dir survived delete"
docker compose exec -T storage-broker sh -c "test -e /mnt/remote_tmp/public/readme.txt" && ok "source file survived the share delete" || bad "source gone after share delete"

echo "== 5g. share recipient explorer (browse + download, setuid as the caller, confined)"
GID=$(curl -sk -b "$JB" --data-urlencode "name=Acme browse" --data-urlencode "recipient_orgs=$OID_THALES" \
  --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/new" | grep -oE '"id":[0-9]+' | grep -oE '[0-9]+')
curl -sk -b "$JB" -o /dev/null --data-urlencode "paths=/mnt/remote_tmp/public/readme.txt" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$GID/add"
GTOKN=$(curl -sk -b "$JB" --data-urlencode "ttl_h=24" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$GID/send" | grep -oE '"token":"[^"]+"' | sed 's/.*":"//;s/"//')
has '"is_share":true' "$(curl -sk -b "$J3" "$EXTERNAL/api/shared-links")" "share shows as a browsable entry in Shared-with-me"
has 'readme.txt'          "$(curl -sk -b "$J3" "$EXTERNAL/api/share/$GTOKN/list")" "group member browses the share (setuid list)"
has 'public sample on Lustre' "$(curl -sk -b "$J3" "$EXTERNAL/action/share/$GTOKN/download?path=readme.txt")" "member downloads a share file (200, setuid as themselves)"
# ── format-aware, size-adaptive, multi-select archive (P3) ──
# Add a folder so the share has >1 entry to multi-select across.
curl -sk -b "$JB" -o /dev/null --data-urlencode "paths=/mnt/remote_tmp/public" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$GID/add"
curl -sk -b "$J3" -o "$TMP/ns.zip" "$EXTERNAL/action/share/$GTOKN/archive"
test "$(head -c2 "$TMP/ns.zip" 2>/dev/null)" = "PK" && ok "default archive is a .zip (PK magic)" || bad "default archive is not a zip"
curl -sk -b "$J3" -o "$TMP/ns.tgz" "$EXTERNAL/action/share/$GTOKN/archive?fmt=tar.gz"
gzip -t "$TMP/ns.tgz" 2>/dev/null && ok "fmt=tar.gz yields a valid gzip archive" || bad "fmt=tar.gz not a valid gzip"
curl -sk -b "$J3" -o "$TMP/ns.tbz" "$EXTERNAL/action/share/$GTOKN/archive?fmt=tar.bz2"
test "$(head -c3 "$TMP/ns.tbz" 2>/dev/null)" = "BZh" && ok "fmt=tar.bz2 yields a bzip2 archive (BZh magic)" || bad "fmt=tar.bz2 not bzip2"
# multi-select a FILE and a FOLDER -> one archive carrying both
curl -sk -b "$J3" -o "$TMP/nsmulti.zip" "$EXTERNAL/action/share/$GTOKN/archive?fmt=zip&item=readme.txt&item=public"
ZL=$(unzip -l "$TMP/nsmulti.zip" 2>/dev/null)
has 'readme.txt' "$ZL" "multi-select archive contains the selected file"
has 'public/'    "$ZL" "multi-select archive contains the selected folder"
# compression level is size-adaptive + surfaced: a tiny selection compresses at FULL level.
curl -sk -b "$J3" -D "$TMP/nsh.txt" -o /dev/null "$EXTERNAL/action/share/$GTOKN/archive?fmt=tar.gz&item=readme.txt"
has 'x-archive-compression: full' "$(tr 'A-Z' 'a-z' < "$TMP/nsh.txt")" "small selection compresses at full level (X-Archive-Compression surfaced)"
# a selection larger than MEDIUM_MAX (50 GiB) downgrades to STORE. A SPARSE file gives a 60 GiB
# apparent size instantly (no disk); we only read the response HEADERS then abort the stream.
docker compose exec -T storage-broker sh -c "truncate -s 60G /mnt/remote_tmp/public/big.sparse && chmod 644 /mnt/remote_tmp/public/big.sparse"
curl -sk -b "$JB" -o /dev/null --data-urlencode "paths=/mnt/remote_tmp/public/big.sparse" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$GID/add"
curl -sk -b "$J3" -D "$TMP/nsbig.txt" -o /dev/null --max-time 4 "$EXTERNAL/action/share/$GTOKN/archive?fmt=tar&item=big.sparse" || true
has 'x-archive-compression: store' "$(tr 'A-Z' 'a-z' < "$TMP/nsbig.txt")" "huge selection downgrades compression to store"
docker compose exec -T storage-broker rm -f /mnt/remote_tmp/public/big.sparse
check "$(curl -sk -b "$JZ" -o /dev/null -w '%{http_code}' "$INTERNAL/api/share/$GTOKN/list")" 403 "non-recipient cannot browse the share (403)"
check "$(curl -sk -b "$J3" -o /dev/null -w '%{http_code}' "$EXTERNAL/api/share/$GTOKN/list?path=../../public")" 403 "path-escape out of the share is refused (403)"
check "$(curl -sk -b "$J3" -o /dev/null -w '%{http_code}' "$EXTERNAL/api/share/$GTOKN/list?path=../../txhub_quarantine")" 403 "recipient cannot escape a share into the quarantine dir (403)"
# ── Unpublish: pull a published share back to Draft. Recipient access cuts off IMMEDIATELY, but the
#    share record + its hardlinks survive (distinct from delete), so it can be re-published. ──
check "$(curl -sk -b "$J3" -o /dev/null -w '%{http_code}' --data-urlencode "csrf_token=$(awk '/fex_csrf/{print $7}' "$J3")" "$INTERNAL/action/share/$GID/unpublish")" 403 "a 3rd-party user cannot unpublish a share (403, role-gated)"
has '"status":"unpublished"' "$(curl -sk -b "$JB" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$GID/unpublish")" "unpublish revokes the share's active publish link"
no  "$GTOKN" "$(curl -sk -b "$J3" "$EXTERNAL/api/shared-links")" "unpublished share disappears from the recipient's Shared-with-me"
check "$(curl -sk -b "$J3" -o /dev/null -w '%{http_code}' "$EXTERNAL/action/share/$GTOKN/download?path=readme.txt")" 404 "download via the revoked link is refused (404)"
has 'Acme browse' "$(curl -sk -b "$JB" "$INTERNAL/api/shares")" "unpublished share still exists in the internal list (not deleted)"
check "$(curl -sk -b "$JB" -o /dev/null -w '%{http_code}' "$INTERNAL/api/share/$GID")" 200 "owner can still open the unpublished share (still active)"
# Re-publish mints a fresh link and access is restored — proving unpublish was reversible.
GTOKN2=$(curl -sk -b "$JB" --data-urlencode "ttl_h=24" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$GID/send" | grep -oE '"token":"[^"]+"' | sed 's/.*":"//;s/"//')
has 'public sample on Lustre' "$(curl -sk -b "$J3" "$EXTERNAL/action/share/$GTOKN2/download?path=readme.txt")" "re-publish restores recipient access with a fresh link"
curl -sk -b "$JB" -o /dev/null --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$GID/delete"

echo "== 5h. multi-partner directory + cross-partner isolation (grp-3pp-saab != grp-3pp-thales)"
JSAAB="$TMP/saab.jar"
check "$(sso_login "$JSAAB" "$EXTERNAL" saabuser fexdemo)" 303 "saabuser (Saab partner, LDAP-federated) logs in via external SSO"
has '"roles":\["3P_USER"\]' "$(curl -sk -b "$JSAAB" "$EXTERNAL/api/files")" "3P_USER resolved from the grp-3pp-saab group claim"
# the partner groups + their members are in the directory (picker source = lister /principals over NSS)
PRIN=$(curl -sk -b "$JB" "$INTERNAL/api/principals")
has 'grp-3pp-bosch' "$PRIN" "partner groups enumerate in the recipient picker (e.g. grp-3pp-bosch)"
has 'cschmidt'      "$PRIN" "partner member users enumerate in the recipient picker (e.g. cschmidt)"
# a link addressed to grp-3pp-thales must NOT reach a grp-3pp-saab member
curl -sk -b "$JB" -o /dev/null \
  --data-urlencode "file_path=/mnt/remote_tmp/public/readme.txt" --data-urlencode "link_type=https" \
  --data-urlencode "ttl_h=24" --data-urlencode "recipient_groups=grp-3pp-thales" \
  --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/link/new"
THLTOK=$(curl -sk -b "$J3" "$EXTERNAL/api/shared-links" | grep -oE '"token":"[^"]+"' | head -1 | sed 's/.*":"//;s/"//')
has 'public sample on Lustre' "$(curl -sk -b "$J3" "$EXTERNAL/action/link/download?token=$THLTOK")" "Thales member (3puser) downloads the grp-3pp-thales link (200)"
no  "$THLTOK" "$(curl -sk -b "$JSAAB" "$EXTERNAL/api/shared-links")" "Saab member does NOT see the Thales-only link"
check "$(curl -sk -b "$JSAAB" -o /dev/null -w '%{http_code}' "$EXTERNAL/action/link/download?token=$THLTOK")" 403 "Saab member is refused the Thales-only download (403 — cross-partner isolation)"

echo "== 5i. seed shares across orgs (a few per org + cross-org) + membership visibility"
# Idempotent: clear SEED shares from a previous run so re-runs don't pile up (leaves exactly one set
# as browsable demo data). App-delete reaps the hardlink dirs; then hard-remove the rows so the
# readable slugs are reusable (a soft-deleted row keeps its globally-unique slug -> else -2, -3, …).
for sid in $(curl -sk -b "$JB" "$INTERNAL/api/shares" | python3 -c 'import sys,json;[print(s["id"]) for s in json.load(sys.stdin).get("shares",[]) if str(s.get("name","")).startswith("SEED")]' 2>/dev/null); do
  curl -sk -b "$JB" -o /dev/null --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$sid/delete"
done
$NSPSQL "DELETE FROM links WHERE share_id IN (SELECT id FROM txhub_shares WHERE name LIKE 'SEED %'); DELETE FROM txhub_shares WHERE name LIKE 'SEED %'" >/dev/null 2>&1 || true
SEED_VOLS=(/fz21 /fz24 /fz22b /fz2aw /fz2bw); SEED_VI=0
# Rotate the CREATOR across internal users (bouchmel VCC, elhosni ZA, pieles VCC) so the
# team view shows varied owners — the whole team can curate shares, not one person.
CSRFZ=$(awk '/fex_csrf/{print $7}' "$JZ"); CSRFP=$(awk '/fex_csrf/{print $7}' "$JP")
SEED_JARS=("$JB" "$JZ" "$JP"); SEED_CSRFS=("$CSRF" "$CSRFZ" "$CSRFP")
mkshare() {  # <name> <recipient_groups csv> — round-robins the volume AND the creating user
  local i=$SEED_VI; SEED_VI=$((SEED_VI + 1))
  local vol=${SEED_VOLS[$((i % ${#SEED_VOLS[@]}))]}
  local j=${SEED_JARS[$((i % ${#SEED_JARS[@]}))]} c=${SEED_CSRFS[$((i % ${#SEED_CSRFS[@]}))]}
  local sid
  sid=$(curl -sk -b "$j" --data-urlencode "name=$1" --data-urlencode "recipient_orgs=$(g2o "$2")" \
        --data-urlencode "volume=$vol" \
        --data-urlencode "csrf_token=$c" "$INTERNAL/action/share/new" | grep -oE '"id":[0-9]+' | grep -oE '[0-9]+')
  [ -n "$sid" ] || { bad "seed share create failed: $1"; return 1; }
  curl -sk -b "$j" -o /dev/null --data-urlencode "paths=/mnt/remote_tmp/public/readme.txt" --data-urlencode "csrf_token=$c" "$INTERNAL/action/share/$sid/add"
  curl -sk -b "$j" -o /dev/null --data-urlencode "ttl_h=48"                                  --data-urlencode "csrf_token=$c" "$INTERNAL/action/share/$sid/send"
}
for org in thales saab bosch continental zf magna denso; do
  mkshare "SEED $org A" "grp-3pp-$org"; mkshare "SEED $org B" "grp-3pp-$org"
done
mkshare "SEED xorg thales+saab"        "grp-3pp-thales,grp-3pp-saab"
mkshare "SEED xorg bosch+continental"  "grp-3pp-bosch,grp-3pp-continental"
mkshare "SEED xorg thales+bosch+denso" "grp-3pp-thales,grp-3pp-bosch,grp-3pp-denso"
ok "seeded 2 shares/org across 7 orgs + 3 cross-org shares (creators rotated: bouchmel/elhosni/pieles)"
# The team view lists every share with its creator; confirm all three creators appear.
ALLSH=$(curl -sk -b "$JB" "$INTERNAL/api/shares")
has '"created_by":"bouchmel"' "$ALLSH" "team view: seeded shares created by bouchmel appear"
has '"created_by":"elhosni"'  "$ALLSH" "team view: seeded shares created by elhosni appear"
has '"created_by":"pieles"'   "$ALLSH" "team view: seeded shares created by pieles appear"
# shares must record the USER-FACING Lustre volume (e.g. /fz21), never the internal lister mount.
SHV=$(curl -sk -b "$JB" "$INTERNAL/api/shares")
has '/fz21'                     "$SHV" "shares record a real Lustre volume (e.g. /fz21)"
no  '/mnt/remote_tmp'           "$SHV" "share location is NOT the raw internal lister mount"
has 'txhub_shares/seed-denso-a' "$SHV" "share folder is a readable path (volume/txhub_shares/<name-slug>)"
# Each member sees THEIR org's shares + any cross-org share that includes their org, and nothing else.
SL3=$(curl -sk -b "$J3" "$EXTERNAL/api/shared-links")
has 'SEED thales A'                "$SL3" "Thales member sees per-org Thales shares"
has 'SEED xorg thales+saab'        "$SL3" "Thales member sees a cross-org share including Thales"
no  'SEED saab A'                  "$SL3" "Thales member does NOT see Saab-only shares"
no  'SEED xorg bosch+continental'  "$SL3" "Thales member does NOT see a cross-org share excluding Thales"
JCS="$TMP/cschmidt.jar"; sso_login "$JCS" "$EXTERNAL" cschmidt fexdemo >/dev/null
SLC=$(curl -sk -b "$JCS" "$EXTERNAL/api/shared-links")
has 'SEED bosch A'                 "$SLC" "Bosch member (cschmidt) sees per-org Bosch shares"
has 'SEED xorg bosch+continental'  "$SLC" "Bosch member sees a cross-org share including Bosch"
has 'SEED xorg thales+bosch+denso' "$SLC" "Bosch member sees the 3-way cross-org share including Bosch"
no  'SEED thales A'                "$SLC" "Bosch member does NOT see Thales-only shares"

echo "== 5j. edit share: ledger, precheck, flatten, add/remove-recipient, remove-entry (Amt-02)"
# preserve-structure add records the source ledger
ESID=$(curl -sk -b "$JB" --data-urlencode "name=Edit test" --data-urlencode "recipient_orgs=$OID_THALES" \
  --data-urlencode "volume=/fz21" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/new" | grep -oE '"id":[0-9]+' | grep -oE '[0-9]+')
curl -sk -b "$JB" -o /dev/null --data-urlencode "paths=/mnt/remote_tmp/public" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$ESID/add"
has 'public/readme.txt'                 "$($NSPSQL "SELECT rel_path FROM txhub_share_files WHERE share_id=$ESID")" "add records the ledger with preserved folder structure"
has '/mnt/remote_tmp/public/readme.txt' "$($NSPSQL "SELECT source_path FROM txhub_share_files WHERE share_id=$ESID")" "ledger stores each hardlink's real source path"
has '"link_type":"hardlink"'            "$(curl -sk -b "$JB" "$INTERNAL/api/share/$ESID?path=public")" "share browse annotates entries as hardlinks (into a subfolder)"
# precheck: a 0700-dir file is unreadable for the 3P recipient; names who's blocked
PC=$(curl -sk -b "$JB" --data-urlencode "paths=/mnt/remote_tmp/bouchmel_dir/notes.txt" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$ESID/precheck")
has '"unreadable"'    "$PC" "precheck flags a folder-protected file as unreadable"
has 'grp-3pp-thales'  "$PC" "precheck names the recipient blocked by folder permissions"
# adding that unreadable file links nothing (Amt-02 on add) and surfaces the skip reason
ADDU=$(curl -sk -b "$JB" --data-urlencode "paths=/mnt/remote_tmp/bouchmel_dir/notes.txt" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$ESID/add")
has '"added":0' "$ADDU" "adding a file the recipients can't read -> nothing linked (Amt-02)"
has 'acl'       "$ADDU" "the skip reason (acl) is returned"
# flatten drops a folder's files at the share root
FSID=$(curl -sk -b "$JB" --data-urlencode "name=Flatten test" --data-urlencode "recipient_orgs=$OID_THALES" \
  --data-urlencode "volume=/fz21" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/new" | grep -oE '"id":[0-9]+' | grep -oE '[0-9]+')
curl -sk -b "$JB" -o /dev/null --data-urlencode "paths=/mnt/remote_tmp/public" --data-urlencode "flatten=true" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$FSID/add"
has 'readme.txt'        "$($NSPSQL "SELECT rel_path FROM txhub_share_files WHERE share_id=$FSID")" "flatten drops files at the share root"
no  'public/readme.txt' "$($NSPSQL "SELECT rel_path FROM txhub_share_files WHERE share_id=$FSID")" "flatten does NOT preserve the folder path"
# add/remove recipient with an ACL re-check: a group-readable source
docker compose exec -T storage-broker sh -c "echo grp-readable > /mnt/remote_tmp/grptest.txt; chown 0:50000 /mnt/remote_tmp/grptest.txt; chmod 640 /mnt/remote_tmp/grptest.txt"
SRCB=$(docker compose exec -T storage-broker stat -c '%a %u %g' /mnt/remote_tmp/grptest.txt | tr -d '\r')
RSID=$(curl -sk -b "$JB" --data-urlencode "name=Recheck test" --data-urlencode "recipient_orgs=$OID_HPE" \
  --data-urlencode "volume=/fz21" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/new" | grep -oE '"id":[0-9]+' | grep -oE '[0-9]+')
curl -sk -b "$JB" -o /dev/null --data-urlencode "paths=/mnt/remote_tmp/grptest.txt" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$RSID/add"
has 'grptest.txt' "$($NSPSQL "SELECT rel_path FROM txhub_share_files WHERE share_id=$RSID")" "group-readable file links for its group recipient (hpe-access)"
# ADD grp-3pp-thales (can't read grptest.txt) -> the item is re-checked and DROPPED
REC=$(curl -sk -b "$JB" --data-urlencode "recipient_orgs=$(g2o hpe-access,grp-3pp-thales)" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$RSID/recipients")
has 'grptest.txt' "$REC" "adding a recipient who can't read an item DROPS it (reported)"
no  'grptest.txt' "$($NSPSQL "SELECT rel_path FROM txhub_share_files WHERE share_id=$RSID")" "the dropped hardlink's ledger row is removed"
SRCA=$(docker compose exec -T storage-broker stat -c '%a %u %g' /mnt/remote_tmp/grptest.txt | tr -d '\r')
[ "$SRCB" = "$SRCA" ] && ok "SOURCE file mode/owner UNCHANGED by the recipient edit (Amt-02: dir-only ACL)" || bad "SOURCE file changed: [$SRCB] -> [$SRCA]"
# REMOVE a recipient -> its share-dir ACL entry is revoked
curl -sk -b "$JB" -o /dev/null --data-urlencode "recipient_orgs=$OID_HPE" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$RSID/recipients"
RDIR=$($NSPSQL "SELECT share_dir FROM txhub_shares WHERE id=$RSID")
no  'group:grp-3pp-thales' "$(docker compose exec -T storage-broker getfacl "$RDIR" 2>/dev/null)" "removing a recipient revokes its share-dir ACL"
has 'group:hpe-access'     "$(docker compose exec -T storage-broker getfacl "$RDIR" 2>/dev/null)" "the remaining recipient keeps its ACL"
# remove a share entry -> unlinked; SOURCE survives
curl -sk -b "$JB" -o /dev/null --data-urlencode "rels=public" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$ESID/remove"
no 'public' "$($NSPSQL "SELECT rel_path FROM txhub_share_files WHERE share_id=$ESID")" "remove unlinks the entry + prunes its ledger rows"
docker compose exec -T storage-broker sh -c "test -e /mnt/remote_tmp/public/readme.txt" && ok "remove keeps the SOURCE file (only the share hardlink is unlinked)" || bad "source gone after remove"
# role + confinement
check "$(curl -sk -b "$J3" -o /dev/null -w '%{http_code}' --data-urlencode "rels=x" --data-urlencode "csrf_token=$(awk '/fex_csrf/{print $7}' "$J3")" "$INTERNAL/action/share/$ESID/remove")" 403 "3P cannot edit shares (remove -> 403, role-gated)"
check "$(curl -sk -b "$JB" -o /dev/null -w '%{http_code}' "$INTERNAL/api/share/$ESID?path=../../public")" 403 "share browse path-escape is refused (403)"
for s in $ESID $FSID $RSID; do curl -sk -b "$JB" -o /dev/null --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$s/delete"; done
docker compose exec -T storage-broker rm -f /mnt/remote_tmp/grptest.txt

echo "== 5k. audited override: force-share past the source ACL check (VCC-only, GRANTS access)"
docker compose exec -T storage-broker sh -c "mkdir -p /mnt/remote_tmp/secretdir; echo 'granted secret' > /mnt/remote_tmp/secretdir/leak.txt; chown 0:0 /mnt/remote_tmp/secretdir /mnt/remote_tmp/secretdir/leak.txt; chmod 700 /mnt/remote_tmp/secretdir; chmod 644 /mnt/remote_tmp/secretdir/leak.txt"
OSID=$(curl -sk -b "$JB" --data-urlencode "name=Override test" --data-urlencode "recipient_orgs=$OID_THALES" --data-urlencode "volume=/fz21" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/new" | grep -oE '"id":[0-9]+' | grep -oE '[0-9]+')
# normal add skips the folder-protected file (Amt-02)
has '"added":0' "$(curl -sk -b "$JB" --data-urlencode "paths=/mnt/remote_tmp/secretdir/leak.txt" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$OSID/add")" "normal add skips the folder-protected file (Amt-02)"
# override is VCC-only: a ZA user is refused
check "$(curl -sk -b "$JZ" -o /dev/null -w '%{http_code}' --data-urlencode "paths=/mnt/remote_tmp/secretdir/leak.txt" --data-urlencode "force=true" --data-urlencode "csrf_token=$(awk '/fex_csrf/{print $7}' "$JZ")" "$INTERNAL/action/share/$OSID/add")" 403 "override is VCC-only (a ZA user gets 403)"
# VCC force -> linked + flagged granted
FADD=$(curl -sk -b "$JB" --data-urlencode "paths=/mnt/remote_tmp/secretdir/leak.txt" --data-urlencode "force=true" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$OSID/add")
has '"added":1' "$FADD" "VCC override force-links the file"
has 'leak.txt'  "$FADD" "the granted item is reported back"
has 't' "$($NSPSQL "SELECT granted FROM txhub_share_files WHERE share_id=$OSID AND rel_path='leak.txt'")" "ledger flags the item as granted"
has '"granted":true' "$(curl -sk -b "$JB" "$INTERNAL/api/share/$OSID")" "share browse flags the item as granted"
# the override GRANTED access: a Thales member can now download a file blocked at its real source
OTOK=$(curl -sk -b "$JB" --data-urlencode "ttl_h=24" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$OSID/send" | grep -oE '"token":"[^"]+"' | sed 's/.*":"//;s/"//')
has 'granted secret' "$(curl -sk -b "$J3" "$EXTERNAL/action/share/$OTOK/download?path=leak.txt")" "override GRANTED access — Thales member downloads the source-blocked file"
has 'share.add' "$(curl -sk -b "$JB" "$INTERNAL/api/activity?limit=60")" "the override is recorded in the audit log"
curl -sk -b "$JB" -o /dev/null --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$OSID/delete"
docker compose exec -T storage-broker rm -rf /mnt/remote_tmp/secretdir

echo "== 5l. organisations (VCC-managed group bundles; shares target orgs; dynamic re-ACL sweep)"
# The Organisations menu is VCC-only (capability on /api/files); ZA can read orgs but not manage them.
has '"can_manage_orgs":true'  "$(curl -sk -b "$JB" "$INTERNAL/api/files")" "VCC gets the can_manage_orgs capability"
has '"can_manage_orgs":false' "$(curl -sk -b "$JZ" "$INTERNAL/api/files")" "ZA does NOT get can_manage_orgs (read-only on orgs)"
ORGL=$(curl -sk -b "$JB" "$INTERNAL/api/orgs")
has '"name":"Thales"'              "$ORGL" "seeded per-partner organisation (Thales)"
has '"name":"Automotive Partners"' "$ORGL" "seeded umbrella org (Automotive Partners bundles the 5 automotive groups)"
check "$(curl -sk -b "$JZ" -o /dev/null -w '%{http_code}' --data-urlencode "name=ZA org" --data-urlencode "csrf_token=$CSRFZ" "$INTERNAL/action/org/new")" 403 "org create is VCC-only (a ZA user gets 403)"
NOID=$(curl -sk -b "$JB" --data-urlencode "name=Smoke Org" --data-urlencode "groups=grp-3pp-thales" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/org/new" | grep -oE '"id":[0-9]+' | grep -oE '[0-9]+')
[ -n "$NOID" ] && ok "VCC creates an organisation" || bad "org create failed"
# A share targeting the org materializes the org's groups onto the share-dir ACL.
SOID=$(curl -sk -b "$JB" --data-urlencode "name=Org sweep share" --data-urlencode "recipient_orgs=$NOID" --data-urlencode "volume=/fz21" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/new" | grep -oE '"id":[0-9]+' | grep -oE '[0-9]+')
ODIR=$($NSPSQL "SELECT share_dir FROM txhub_shares WHERE id=$SOID")
has 'group:grp-3pp-thales' "$(docker compose exec -T storage-broker getfacl "$ODIR" 2>/dev/null)" "a share targeting the org gets the org's group on its dir ACL"
check "$(curl -sk -b "$JB" -o /dev/null -w '%{http_code}' --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/org/$NOID/delete")" 409 "org delete is refused while a share still targets it (409)"
# Dynamic sweep — ADD a group to the org: every targeting share's dir ACL re-materializes.
curl -sk -b "$JB" -o /dev/null --data-urlencode "groups=grp-3pp-thales,grp-3pp-saab" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/org/$NOID/groups"
has 'group:grp-3pp-saab'   "$(docker compose exec -T storage-broker getfacl "$ODIR" 2>/dev/null)" "editing the org's groups SWEEPS the targeting share's dir ACL (adds grp-3pp-saab)"
has 'group:grp-3pp-thales' "$(docker compose exec -T storage-broker getfacl "$ODIR" 2>/dev/null)" "the original org group survives the sweep"
# Dynamic sweep — REMOVE a group: its ACL entry is revoked on the targeting share.
curl -sk -b "$JB" -o /dev/null --data-urlencode "groups=grp-3pp-saab" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/org/$NOID/groups"
no  'group:grp-3pp-thales' "$(docker compose exec -T storage-broker getfacl "$ODIR" 2>/dev/null)" "removing a group from the org REVOKES it on the targeting share (dir ACL)"
# Amt-02 in the sweep: a file only hpe-access can read; adding a group that CAN'T read it drops the item.
docker compose exec -T storage-broker sh -c "echo orgsecret > /mnt/remote_tmp/orgtest.txt; chown 0:50000 /mnt/remote_tmp/orgtest.txt; chmod 640 /mnt/remote_tmp/orgtest.txt"
curl -sk -b "$JB" -o /dev/null --data-urlencode "groups=hpe-access"                 --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/org/$NOID/groups"
curl -sk -b "$JB" -o /dev/null --data-urlencode "paths=/mnt/remote_tmp/orgtest.txt" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$SOID/add"
has 'orgtest.txt' "$($NSPSQL "SELECT rel_path FROM txhub_share_files WHERE share_id=$SOID")" "hpe-access-readable file links while the org = hpe-access"
OSRCB=$(docker compose exec -T storage-broker stat -c '%a %u %g' /mnt/remote_tmp/orgtest.txt | tr -d '\r')
curl -sk -b "$JB" -o /dev/null --data-urlencode "groups=hpe-access,grp-3pp-thales" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/org/$NOID/groups"
no  'orgtest.txt' "$($NSPSQL "SELECT rel_path FROM txhub_share_files WHERE share_id=$SOID")" "the sweep re-runs Amt-02: adding a group that can't read an item DROPS it from the share"
OSRCA=$(docker compose exec -T storage-broker stat -c '%a %u %g' /mnt/remote_tmp/orgtest.txt | tr -d '\r')
[ "$OSRCB" = "$OSRCA" ] && ok "SOURCE file mode/owner UNCHANGED by the org sweep (Amt-02: dir-only ACL)" || bad "SOURCE changed by sweep: [$OSRCB] -> [$OSRCA]"
# Cleanup — delete the share, then the org (now unreferenced) succeeds.
curl -sk -b "$JB" -o /dev/null --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$SOID/delete"
check "$(curl -sk -b "$JB" -o /dev/null -w '%{http_code}' --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/org/$NOID/delete")" 200 "org delete succeeds once no share targets it (200)"
docker compose exec -T storage-broker rm -f /mnt/remote_tmp/orgtest.txt

echo "== 5m. SFTP / SCP / rsync download (SSH gateway; setuid-as-recipient, download-only)"
# A share exposed over SSH. The sftp-gateway sshd authenticates the recipient's directory password
# and runs the session AS them, so the kernel ACL enforces reads exactly like the setuid broker.
SF_ID=$(curl -sk -b "$JB" --data-urlencode "name=SFTP smoke" --data-urlencode "recipient_orgs=$OID_THALES" \
  --data-urlencode "sftp_auth_mode=sssd" --data-urlencode "https_auth_mode=sssd" --data-urlencode "volume=/fz21" \
  --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/new" | grep -oE '"id":[0-9]+' | grep -oE '[0-9]+')
curl -sk -b "$JB" -o /dev/null --data-urlencode "paths=/mnt/remote_tmp/public/readme.txt" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$SF_ID/add"
curl -sk -b "$JB" -o /dev/null --data-urlencode "ttl_h=168" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$SF_ID/send"
SF_SLUG=$($NSPSQL "SELECT slug FROM txhub_shares WHERE id=$SF_ID")
SFSRC0=$(docker compose exec -T storage-broker stat -c '%a %u %g' /mnt/remote_tmp/public/readme.txt | tr -d '\r')
has '"sftp_auth_mode":"sssd"' "$(curl -sk -b "$JB" "$INTERNAL/api/shares")" "share records sftp_auth_mode=sssd"
# /internal/sftp-map (broker-secret gated) expands the org's groups to member usernames.
SFMAP=$(docker compose exec -T sftp-gateway sh -c "python3 - <<PY
import urllib.request,ssl,json
ctx=ssl.create_default_context(cafile='/etc/sssd/fex-ca.crt')
req=urllib.request.Request('https://apihub-nginx:8443/internal/sftp-map',headers={'X-Broker-Secret':'\$FEX_STORAGE_BROKER_SECRET'})
print(urllib.request.urlopen(req,timeout=10,context=ctx).read().decode())
PY")
has '"3puser"' "$SFMAP" "sftp-map lists a group member (3puser via grp-3pp-thales) as a recipient"
# Wait for the reconciler to materialize 3puser's per-user landing (bind-mount of the share).
for _i in $(seq 1 20); do docker compose exec -T sftp-gateway test -d "/srv/sftp/3puser/$SF_SLUG" 2>/dev/null && break; sleep 2; done
docker compose exec -T sftp-gateway test -d "/srv/sftp/3puser/$SF_SLUG" \
  && ok "reconciler built 3puser's My Shares landing (folder=$SF_SLUG)" || bad "reconciler did not build the landing"
# Drive the three clients from a throwaway container on the compose network (expect handles the pw prompt).
SFNET=$(docker network ls --format '{{.Name}}' | grep fexnet | head -1)
SFCK=$(docker run --rm --network "$SFNET" -e H=sftp-gateway -e U=3puser -e PW=fexdemo -e NU=saabuser -e NPW=fexdemo \
  -e SLUG="$SF_SLUG" -e WANT="public sample on Lustre" \
  -v "$PWD/smoke/sftp-client-check.sh:/c.sh:ro" alpine:3.20 sh /c.sh 2>&1)
has 'RESULT sftp_list PASS'      "$SFCK" "SFTP: the landing lists the recipient's share"
has 'RESULT sftp_get PASS'       "$SFCK" "SFTP: download returns the source bytes (setuid as the recipient)"
has 'RESULT scp_get PASS'        "$SFCK" "SCP: download returns the source bytes"
has 'RESULT rsync_get PASS'      "$SFCK" "rsync: download returns the source bytes"
has 'RESULT upload_refused PASS' "$SFCK" "SFTP upload is refused (download-only; read-only mounts)"
has 'Only SFTP, SCP and rsync'   "$SFCK" "an interactive shell / arbitrary command is refused"
SFNR=$(echo "$SFCK" | awk '/---shell-check-above---/{f=1;next} /---nonrecip-check-above---/{f=0} f')
no  "$SF_SLUG" "$SFNR" "a non-recipient (saabuser) does not see the share over SFTP"
# Amt-02: reads are setuid and nothing is written; the SOURCE inode is untouched by the SFTP reads.
SFSRC1=$(docker compose exec -T storage-broker stat -c '%a %u %g' /mnt/remote_tmp/public/readme.txt | tr -d '\r')
[ "$SFSRC0" = "$SFSRC1" ] && ok "SOURCE inode mode/owner unchanged by SFTP reads (Amt-02: setuid, read-only)" || bad "SFTP touched the source: [$SFSRC0] -> [$SFSRC1]"
curl -sk -b "$JB" -o /dev/null --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$SF_ID/delete"

echo "== 6. logout ends the Keycloak session (can switch users)"
JL="$TMP/logout.jar"
sso_login "$JL" "$INTERNAL" bouchmel fexdemo >/dev/null
AUTH1=$(curl -sk -b "$JL" -o /dev/null -w '%{redirect_url}' "$INTERNAL/action/oauth/login")
check "$(curl -sk -b "$JL" -o /dev/null -w '%{http_code}' "$AUTH1")" 302 "before logout: Keycloak silently re-auths (SSO session live)"
# POST logout (app clears its session, 302s to Keycloak's end-session URL), then
# GET that URL like a browser to actually end the Keycloak SSO session.
LOGOUT_KC=$(curl -sk -b "$JL" -o /dev/null -w '%{redirect_url}' -X POST "$INTERNAL/action/logout")
curl -sk -b "$JL" -c "$JL" -L -o /dev/null "$LOGOUT_KC"
AUTH2=$(curl -sk -b "$JL" -o /dev/null -w '%{redirect_url}' "$INTERNAL/action/oauth/login")
check "$(curl -sk -b "$JL" -o /dev/null -w '%{http_code}' "$AUTH2")" 200 "after logout: Keycloak prompts again (session ended -> can switch users)"

echo "== 7. file explorer — setuid lister (ACL-enforced) + StarFish catalog"
ROOTS=$(curl -sk -b "$JB" "$INTERNAL/api/files")
has 'fz21' "$ROOTS" "explorer roots include the Lustre volume fz21"
has '"tier":"nfs"' "$ROOTS" "explorer roots include an NFS NetApp tier"
HOMEB=$(curl -sk -b "$JB" "$INTERNAL/api/files?vol=nfs:/home&path=bouchmel")
has 'notes.txt' "$HOMEB" "bouchmel browses his OWN NFS home (via the lister)"
OTHER=$(curl -sk -b "$JB" "$INTERNAL/api/files?vol=nfs:/home&path=elhosni")
if echo "$OTHER" | grep -q '"files":\[\]'; then ok "ACL: bouchmel canNOT list elhosni's 0700 home"; else bad "ACL LEAK: elhosni's home listed to bouchmel"; fi
has 'private notes for bouchmel' "$(curl -sk -b "$JB" "$INTERNAL/action/download?path=/home/bouchmel/notes.txt")" "download own file (setuid, ACL-enforced)"
check "$(curl -sk -b "$JB" -o /dev/null -w '%{http_code}' "$INTERNAL/action/download?path=/home/elhosni/notes.txt")" 403 "ACL: download of another user's private file -> 403 (no override)"
has 'bouchmel_dir' "$(curl -sk -b "$JB" "$INTERNAL/api/files?vol=fz21")" "Lustre browse via StarFish lists directories"
SZ=$(curl -sk -b "$JB" "$INTERNAL/action/folder-size?path=/home/bouchmel/projects")
has '"bytes"' "$SZ" "folder-size (du) returns a byte count"

echo "== 8. immutable audit trail (append-only, VCC-only)"
# bouchmel (VCC) can read the trail; it captured the earlier actions.
ACT=$(curl -sk -b "$JB" "$INTERNAL/api/activity?limit=500")
has '"event_type":"login"'         "$ACT" "audit recorded the SSO login"
has '"event_type":"link.create"'   "$ACT" "audit recorded the share-link creation"
has '"event_type":"file.download"' "$ACT" "audit recorded the file download"
has '"outcome":"denied"'           "$ACT" "audit recorded a denial (e.g. the ACL-blocked download)"
# 3P must NOT see the audit trail (VCC-only enforcement, not just a hidden tab)
check "$(curl -sk -b "$J3" -o /dev/null -w '%{http_code}' "$EXTERNAL/api/activity")" 403 "3P denied access to the audit trail"
# CSV export returns the header row
has 'event_type' "$(curl -sk -b "$JB" "$INTERNAL/action/activity/export?format=csv")" "audit CSV export works"
# append-only: the DB trigger rejects UPDATE and DELETE even for the app's role
PSQL="docker compose exec -T postgres psql -U ${POSTGRES_USER:-fex_api} -d ${POSTGRES_DB:-fexdb} -c"
has 'append-only' "$($PSQL "UPDATE audit_events SET outcome='x' WHERE id=1" 2>&1)" "audit_events UPDATE rejected (append-only)"
has 'append-only' "$($PSQL "DELETE FROM audit_events WHERE id=1" 2>&1)" "audit_events DELETE rejected (append-only)"

echo "== 9. observability (Prometheus metrics + Grafana)"
# apihub serves aggregated metrics on the side port 9100 (plain HTTP, no TLS).
MET=$(curl -s "http://localhost:${FEX_METRICS_PORT:-9100}/metrics")
has 'fex_audit_events_total'  "$MET" "apihub exports the audit-derived counter on :9100"
has 'fex_http_requests_total' "$MET" "apihub exports HTTP request metrics"
has 'event_type="login"'      "$MET" "audit-derived metric carries event labels (login)"
# Prometheus has scraped the apihub target
TGT=$(curl -s "http://localhost:${FEX_PROMETHEUS_PORT:-9090}/api/v1/targets")
has 'fex-apihub'    "$TGT" "Prometheus knows the fex-apihub job"
has '"health":"up"' "$TGT" "Prometheus scrape of apihub:9100 is up"
# Grafana is up (datasource + dashboard auto-provisioned)
has '"database": *"ok"' "$(curl -s "http://localhost:${FEX_GRAFANA_PORT:-3000}/api/health")" "Grafana is healthy"

# NOTE: the data-sharing *agreements* feature was removed; its section (formerly
# §10) is gone. The 3P CSRF token it defined is still needed by §12 below.
CSRF3=$(awk '/fex_csrf/{print $7}' "$J3")

echo "== 11. self-service audit (own activity; STRICTLY self-scoped, 3P-accessible)"
# Any signed-in user can read THEIR OWN audit trail — including 3P, who are barred
# from the full /api/activity view (see §8). The actor filter is server-set from the
# session, never a client param.
MYA3=$(curl -sk -b "$J3" "$EXTERNAL/api/my-activity")
has '"events"'     "$MYA3" "3P can read their own activity log (/api/my-activity)"
has '"event_type"' "$MYA3" "3P self-audit contains their own events (login/download/request)"
MYAB=$(curl -sk -b "$JB" "$INTERNAL/api/my-activity")
has 'notes.txt'    "$MYAB" "VCC sees their OWN file event (downloaded /home/bouchmel/notes.txt) in my-activity"
# ISOLATION (the security property): a 3P must NEVER see another user's events.
no '/home/bouchmel' "$MYA3" "self-audit isolation: 3P does NOT see the VCC's file events"
no '"event_type":"link.create"' "$MYA3" "self-audit isolation: 3P does NOT see the VCC's link.create events"
# The full trail stays VCC-only (3P still denied the admin view).
check "$(curl -sk -b "$J3" -o /dev/null -w '%{http_code}' "$EXTERNAL/api/activity")" 403 "3P still denied the FULL audit trail (/api/activity remains VCC-only)"

echo "== 12. share change-request lifecycle (3P requests share changes -> VCC reviews -> resolve)"
if [ "$SMOKE_SHARE_REQUESTS" != "1" ]; then
  skip "share change-request lifecycle (FEX_SHARE_REQUESTS_ENABLED off)"
else
# A share the 3P (via grp-3pp-thales) is a recipient of.
SR_NEW=$(curl -sk -b "$JB" --data-urlencode "name=SR lifecycle share" --data-urlencode "recipient_orgs=$OID_THALES" --data-urlencode "volume=/fz21" --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/new")
SR_ID=$(echo "$SR_NEW" | grep -oE '"id":[0-9]+' | head -1 | grep -oE '[0-9]+')
# 3P submits a BUNDLED change-request against it (add a picked file + add a recipient + extend).
SRP='{"add_files":[{"path":"/mnt/remote_tmp/public/readme.txt","name":"readme.txt","type":"file"}],"recipients":{"add_users":["amayer"],"remove_users":[],"add_groups":[],"remove_groups":[]},"extend":{"ttl_h":720}}'
SRR=$(curl -sk -b "$J3" -F "target_kind=existing" -F "share_id=$SR_ID" -F "payload=$SRP" -F "justification=need the readme and amayer added" -F "csrf_token=$CSRF3" "$EXTERNAL/action/share-request")
has '"status":"success"' "$SRR" "3P submits a bundled share change-request (-> pending)"
SRID=$(echo "$SRR" | grep -oE '"id":[0-9]+' | grep -oE '[0-9]+')
# Recipient-gate: a non-recipient (saabuser) cannot request changes to this share.
JSR="$TMP/sr-saab.jar"; sso_login "$JSR" "$EXTERNAL" saabuser fexdemo >/dev/null; CSRFSR=$(awk '/fex_csrf/{print $7}' "$JSR")
check "$(curl -sk -o /dev/null -w '%{http_code}' -b "$JSR" -F "target_kind=existing" -F "share_id=$SR_ID" -F "payload=$SRP" -F "justification=x" -F "csrf_token=$CSRFSR" "$EXTERNAL/action/share-request")" 403 "a non-recipient cannot request changes to a share -> 403"
# An empty change-set is rejected.
check "$(curl -sk -o /dev/null -w '%{http_code}' -b "$J3" -F "target_kind=existing" -F "share_id=$SR_ID" -F 'payload={}' -F "justification=x" -F "csrf_token=$CSRF3" "$EXTERNAL/action/share-request")" 400 "an empty change-set is rejected -> 400"
# 3P sees it in their own list; VCC sees it in the review queue with its justification + summary.
has "\"id\":$SRID" "$(curl -sk -b "$J3" "$EXTERNAL/api/my-share-requests")" "3P sees their request under My requests"
QUEUE=$(curl -sk -b "$JB" "$INTERNAL/api/share-requests")
has 'need the readme and amayer added' "$QUEUE" "VCC review queue lists the request with its justification"
has '"add_recipients":1' "$QUEUE" "the queue carries a structured change summary (recipient add counted)"
# Role-gating: a 3P cannot resolve requests (VCC-only).
check "$(curl -sk -o /dev/null -w '%{http_code}' -b "$J3" -F "outcome=approved" -F "csrf_token=$CSRF3" "$EXTERNAL/action/share-request/$SRID/resolve")" 403 "a 3P cannot resolve requests (VCC-only) -> 403"
# VCC resolves it approved (after applying via the editor); both sides see the outcome.
has '"status":"approved"' "$(curl -sk -b "$JB" -F "outcome=approved" -F "comment=applied via editor" -F "csrf_token=$CSRF" "$INTERNAL/action/share-request/$SRID/resolve")" "VCC resolves the request -> approved"
# Approve is RECORD-ONLY: resolving records the outcome but does NOT itself apply the change-set — the
# VCC applies it separately through the normal share tools. The requested add (amayer + readme.txt) must
# NOT have landed merely from approving; that is the "nothing auto-applies" guarantee.
SR_AFTER=$(curl -sk -b "$JB" "$INTERNAL/api/share/$SR_ID")
no 'amayer'     "$SR_AFTER" "approve does NOT auto-add the requested recipient (nothing auto-applies)"
no 'readme.txt' "$SR_AFTER" "approve does NOT auto-add the requested file (apply is separate from approve)"
has '"status":"approved"' "$(curl -sk -b "$J3" "$EXTERNAL/api/my-share-requests")" "3P sees the approved outcome + reviewer note"
# Re-resolving a settled request is refused.
check "$(curl -sk -o /dev/null -w '%{http_code}' -b "$JB" -F "outcome=denied" -F "csrf_token=$CSRF" "$INTERNAL/action/share-request/$SRID/resolve")" 409 "re-resolving a settled request -> 409"
# A brand-new-share request works too (target=new).
NSR=$(curl -sk -b "$J3" -F "target_kind=new" -F 'payload={"new_share":{"name":"Falcon project data"},"add_files":[{"path":"/mnt/remote_tmp/public/readme.txt","name":"readme.txt","type":"file"}]}' -F "justification=new project needs its own share" -F "csrf_token=$CSRF3" "$EXTERNAL/action/share-request")
has '"status":"success"' "$NSR" "3P can request a brand-new share (target=new)"
# cleanup the lifecycle share (its requests cascade)
curl -sk -b "$JB" -o /dev/null --data-urlencode "csrf_token=$CSRF" "$INTERNAL/action/share/$SR_ID/delete"
fi

echo
echo "================================"
echo "  PASS: $PASS   FAIL: $FAIL   SKIP: $SKIP"
echo "================================"
[ "$FAIL" -eq 0 ]
