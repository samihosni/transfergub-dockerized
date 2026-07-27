#!/bin/sh
# Render sssd.conf from env (keeps the readonly bind password out of the image),
# start SSSD, then run the WebDAV auth broker in the foreground.
set -eu

: "${AD_DOMAIN:=int.oden2.com}"
: "${FEX_LDAP_READONLY_PW:?FEX_LDAP_READONLY_PW must be set}"
: "${FEX_LDAP_URI:=ldap://openldap:389}"
: "${FEX_LDAP_CA:=/etc/sssd/fex-ca.crt}"
: "${FEX_LDAP_TLS_REQCERT:=demand}"

# int.oden2.com -> dc=int,dc=oden2,dc=com
FEX_LDAP_BASE_DN="dc=$(echo "$AD_DOMAIN" | sed 's/\./,dc=/g')"
export FEX_LDAP_BASE_DN FEX_LDAP_URI FEX_LDAP_CA FEX_LDAP_TLS_REQCERT FEX_LDAP_READONLY_PW

envsubst \
  '${FEX_LDAP_URI} ${FEX_LDAP_BASE_DN} ${FEX_LDAP_READONLY_PW} ${FEX_LDAP_CA} ${FEX_LDAP_TLS_REQCERT}' \
  < /etc/sssd/sssd.conf.tmpl > /etc/sssd/sssd.conf
chmod 600 /etc/sssd/sssd.conf

mkdir -p /var/lib/sss/db /var/lib/sss/mc /var/lib/sss/pipes /var/log/sssd

# Start SSSD (backgrounds itself), give the responders a moment to come up.
/usr/sbin/sssd -D --logger=files
i=0
while [ ! -S /var/lib/sss/pipes/pam ]; do
    i=$((i + 1))
    [ "$i" -gt 30 ] && { echo "[webdav-auth] SSSD pam responder never appeared"; exit 1; }
    sleep 0.3
done
echo "[webdav-auth] SSSD up; serving WebDAV auth on :${FEX_WEBDAV_AUTH_PORT:-8080}"

exec python3 /opt/fex/authd.py
