#!/bin/sh
# Render the Keycloak realm from the committed template WITHOUT jq/apk (airgap-safe): sed does the
# @PLACEHOLDER@ substitution, python3 strips the _comment keys (which aren't valid Keycloak fields).
# Mirrors docker/config/render.sh, but runs on the host (RHEL ships python3) instead of an
# internet-needing alpine container.
#
# Usage: render-realm.sh <template> <output>   (secrets come from the environment)
set -eu
TMPL="$1"
OUT="$2"
: "${AD_DOMAIN:=int.oden2.com}"
: "${LDAP_READONLY_PASSWORD:?required}"
: "${OAUTH_CLIENT_SECRET:?required}"
: "${LDAP_USER_PASSWORD:=fexdemo}"

BASE_DN="dc=$(echo "$AD_DOMAIN" | sed 's/\./,dc=/g')"

sed -e "s|@BASE_DN@|${BASE_DN}|g" \
    -e "s|@LDAP_READONLY_PASSWORD@|${LDAP_READONLY_PASSWORD}|g" \
    -e "s|@CLIENT_SECRET@|${OAUTH_CLIENT_SECRET}|g" \
    -e "s|@USER_PASSWORD@|${LDAP_USER_PASSWORD}|g" \
    "$TMPL" \
  | python3 -c 'import json,sys
def strip(o):
    if isinstance(o, dict): return {k: strip(v) for k, v in o.items() if not k.startswith("_comment")}
    if isinstance(o, list): return [strip(x) for x in o]
    return o
json.dump(strip(json.load(sys.stdin)), sys.stdout, indent=2)' > "$OUT"

# Retarget the browser-facing origins from the template's localhost defaults to the deploy's
# public host (bare IP or hostname), so the OIDC redirect_uri / webOrigins / logout match how the
# user actually browses. No-op when PUBLIC_HOST is unset or localhost (dev-equivalent).
if [ -n "${PUBLIC_HOST:-}" ] && [ "$PUBLIC_HOST" != "localhost" ]; then
    sed -e "s|localhost:${INTERNAL_PORT:-9443}|${PUBLIC_HOST}:${INTERNAL_PORT:-9443}|g" \
        -e "s|localhost:${EXTERNAL_PORT:-9444}|${PUBLIC_HOST}:${EXTERNAL_PORT:-9444}|g" \
        "$OUT" > "$OUT.tmp" && mv "$OUT.tmp" "$OUT"
fi

if grep -q '@[A-Z_]*@' "$OUT"; then
    echo "[render-realm] FATAL: unsubstituted placeholder in $OUT:" >&2
    grep -o '@[A-Z_]*@' "$OUT" | sort -u >&2
    exit 1
fi
echo "[render-realm] wrote $OUT"
