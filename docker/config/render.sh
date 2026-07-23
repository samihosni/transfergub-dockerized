#!/bin/sh
# Renders the Keycloak realm from the committed template, substituting secrets
# from .env. Output goes to a volume (kcimport), never to git.
set -eu

: "${AD_DOMAIN:=int.oden2.com}"
: "${LDAP_READONLY_PASSWORD:?required}"
: "${OAUTH_CLIENT_SECRET:?required}"
: "${LDAP_USER_PASSWORD:=fexdemo}"

apk add --no-cache jq >/dev/null 2>&1

BASE_DN="dc=$(echo "$AD_DOMAIN" | sed 's/\./,dc=/g')"

# jq strips the _comment keys, which are not valid Keycloak fields.
sed -e "s|@BASE_DN@|${BASE_DN}|g" \
    -e "s|@LDAP_READONLY_PASSWORD@|${LDAP_READONLY_PASSWORD}|g" \
    -e "s|@CLIENT_SECRET@|${OAUTH_CLIENT_SECRET}|g" \
    -e "s|@USER_PASSWORD@|${LDAP_USER_PASSWORD}|g" \
    /tmpl/keycloak/realm-fex.json.tmpl \
  | jq 'walk(if type == "object" then with_entries(select(.key | startswith("_comment") | not)) else . end)' \
  > /out-keycloak/realm-fex.json

# An unsubstituted placeholder would start fine and fail at first login.
if grep -q '@[A-Z_]*@' /out-keycloak/realm-fex.json; then
    echo "[config] FATAL: unsubstituted placeholder in realm-fex.json:"
    grep -o '@[A-Z_]*@' /out-keycloak/realm-fex.json | sort -u
    exit 1
fi

echo "[config] realm for ${BASE_DN}, $(jq '.clients | length' /out-keycloak/realm-fex.json) client(s)"
