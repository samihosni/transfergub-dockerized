#!/bin/sh
# Run the WebDAV auth broker in the foreground. Directory identity (pam_sss) comes from either:
#   - the HOST's SSSD (FEX_USE_HOST_SSSD=true) — the prod path on AD-joined VMs, where the host's
#     /var/lib/sss/{pipes,mc} are bind-mounted in and we use them without running our own daemon; or
#   - an in-container SSSD we render + start ourselves (the default / local dev path -> OpenLDAP).
set -eu

if [ "${FEX_USE_HOST_SSSD:-false}" = "true" ]; then
    # Host SSSD: pam_sss/nss_sss are just client libs — they only need the mounted socket, not a daemon.
    i=0
    while [ ! -S /var/lib/sss/pipes/pam ]; do
        i=$((i + 1))
        [ "$i" -gt 30 ] && { echo "[webdav-auth] host SSSD pam socket not mounted at /var/lib/sss/pipes/pam"; exit 1; }
        sleep 0.3
    done
    echo "[webdav-auth] using host SSSD; serving WebDAV auth on :${FEX_WEBDAV_AUTH_PORT:-8080}"
else
    # Dev: render sssd.conf from env (keeps the readonly bind password out of the image) + start SSSD.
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
fi

exec python3 /opt/fex/authd.py
