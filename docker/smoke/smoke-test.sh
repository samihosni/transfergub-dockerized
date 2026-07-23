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

PASS=0; FAIL=0
ok()   { echo "  ✓ $1"; PASS=$((PASS+1)); }
bad()  { echo "  ✗ $1"; FAIL=$((FAIL+1)); }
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

echo "== 3. external SSO (3puser, Keycloak-local) — group -> 3P_USER"
J3="$TMP/3p.jar"
check "$(sso_login "$J3" "$EXTERNAL" 3puser fexdemo)" 303 "3puser logs in via external SSO"
F3=$(curl -sk -b "$J3" "$EXTERNAL/api/files")
has '"roles":\["3P_USER"\]' "$F3" "3P_USER resolved from the 3p-users group claim"

echo "== 4. portal boundary + no direct app access"
check "$(sso_login "$TMP/x1.jar" "$INTERNAL" 3puser fexdemo)" 403 "3P refused on the internal portal"
check "$(sso_login "$TMP/x2.jar" "$EXTERNAL" bouchmel fexdemo)" 403 "internal user refused on the external portal"
curl -sk --max-time 3 -o /dev/null "http://localhost:${APP_PORT}/health" 2>/dev/null \
  && bad "apihub app port ${APP_PORT} is reachable from host" \
  || ok "apihub app port not published (no X-Source spoofing)"

echo "== 5. share link create + download (datamover, token-gated)"
CSRF=$(awk '/fex_csrf/{print $7}' "$JB")
LINK=$(curl -sk -b "$JB" \
  --data-urlencode "file_path=/mnt/remote_tmp/public/readme.txt" \
  --data-urlencode "link_type=https" \
  --data-urlencode "ttl_h=24" \
  --data-urlencode "csrf_token=$CSRF" \
  "$INTERNAL/action/link/new")
has '/dl/' "$LINK" "https link created (world-readable /public file)"
DL_URL=$(echo "$LINK" | grep -oE 'https://[^"]*/dl/[^"]*' | head -1)
has 'public sample on Lustre' "$(curl -sk "$DL_URL")" "download via datamover returns the file"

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

echo
echo "================================"
echo "  PASS: $PASS   FAIL: $FAIL"
echo "================================"
[ "$FAIL" -eq 0 ]
