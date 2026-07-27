#!/bin/sh
# First-boot init, then exec slapd. Re-seed with `docker compose down -v`.
set -eu

: "${LDAP_DOMAIN:=int.oden2.com}"
: "${LDAP_ORG:=FEX}"
: "${LDAP_ADMIN_PASSWORD:?LDAP_ADMIN_PASSWORD must be set}"
: "${LDAP_READONLY_PASSWORD:?LDAP_READONLY_PASSWORD must be set}"
: "${LDAP_USER_PASSWORD:=fexdemo}"

# int.oden2.com -> dc=int,dc=oden2,dc=com  (kept in step with AD_BASE_DN)
BASE_DN="dc=$(echo "$LDAP_DOMAIN" | sed 's/\./,dc=/g')"

# Refresh the StartTLS material on every boot: /etc/ldap is ephemeral but
# cn=config (persisted in the ldapconfig volume) references these fixed paths,
# so they must exist before slapd starts — even on an image rebuild that skips
# the first-boot seed below.
if [ -f /run/ldap-tls/server.crt ]; then
    cp /run/ldap-tls/server.crt /etc/ldap/fex-tls.crt
    cp /run/ldap-tls/server.key /etc/ldap/fex-tls.key
    cp /run/ldap-tls/ca.crt     /etc/ldap/fex-ca.crt
    chown openldap:openldap /etc/ldap/fex-tls.crt /etc/ldap/fex-tls.key /etc/ldap/fex-ca.crt
    chmod 600 /etc/ldap/fex-tls.key
else
    echo "[openldap] WARNING: /run/ldap-tls/server.crt absent — StartTLS unavailable (run docker/certs/gen-certs.sh)"
fi

# Sentinel, not data.mdb: a half-finished seed must not look complete on restart.
if [ ! -f /var/lib/ldap/.fex-seeded ]; then
    echo "[openldap] first boot: creating ${BASE_DN}"

    debconf-set-selections <<EOF
slapd slapd/no_configuration boolean false
slapd slapd/domain string ${LDAP_DOMAIN}
slapd shared/organization string ${LDAP_ORG}
slapd slapd/password1 password ${LDAP_ADMIN_PASSWORD}
slapd slapd/password2 password ${LDAP_ADMIN_PASSWORD}
slapd slapd/backend string MDB
slapd slapd/purge_database boolean true
slapd slapd/move_old_database boolean true
EOF
    rm -rf /etc/ldap/slapd.d/* /var/lib/ldap/*
    dpkg-reconfigure -f noninteractive slapd >/dev/null

    # ldapi:/// is needed for the -Y EXTERNAL bind to cn=config below.
    slapd -h "ldap://127.0.0.1:389/ ldapi:///" -u openldap -g openldap
    i=0
    while ! ldapsearch -x -H ldap://127.0.0.1 -b "" -s base >/dev/null 2>&1; do
        i=$((i + 1))
        [ "$i" -gt 30 ] && { echo "[openldap] slapd failed to start"; exit 1; }
        sleep 0.5
    done

    READONLY_PW_HASH=$(slappasswd -s "$LDAP_READONLY_PASSWORD")
    USER_PW_HASH=$(slappasswd -s "$LDAP_USER_PASSWORD")

    mkdir -p /tmp/ldif
    for f in /ldif/*.ldif; do
        out="/tmp/ldif/$(basename "$f")"
        sed -e "s|@BASE_DN@|${BASE_DN}|g" \
            -e "s|@READONLY_PW_HASH@|${READONLY_PW_HASH}|g" \
            -e "s|@USER_PW_HASH@|${USER_PW_HASH}|g" \
            "$f" > "$out"
        echo "[openldap] applying $(basename "$f")"
        ldapadd -x -H ldap://127.0.0.1 -D "cn=admin,${BASE_DN}" \
                -w "$LDAP_ADMIN_PASSWORD" -f "$out"
    done
    rm -rf /tmp/ldif

    # TLS: SSSD (and thus WebDAV auth) refuses cleartext password binds, so the
    # directory must offer StartTLS. Register the cert paths in cn=config once
    # (persists in the ldapconfig volume); the files themselves are refreshed on
    # every boot below, since /etc/ldap is ephemeral.
    if [ -f /etc/ldap/fex-tls.crt ]; then
        ldapmodify -Y EXTERNAL -H ldapi:/// >/dev/null <<EOF
dn: cn=config
changetype: modify
add: olcTLSCACertificateFile
olcTLSCACertificateFile: /etc/ldap/fex-ca.crt
-
add: olcTLSCertificateFile
olcTLSCertificateFile: /etc/ldap/fex-tls.crt
-
add: olcTLSCertificateKeyFile
olcTLSCertificateKeyFile: /etc/ldap/fex-tls.key
EOF
        echo "[openldap] StartTLS registered in cn=config"
    fi

    # Debian's default ACL allows anonymous read of every entry. Require a bind.
    ldapmodify -Y EXTERNAL -H ldapi:/// >/dev/null <<EOF
dn: olcDatabase={1}mdb,cn=config
changetype: modify
replace: olcAccess
olcAccess: {0}to attrs=userPassword by self write by anonymous auth by dn="cn=admin,${BASE_DN}" write by * none
olcAccess: {1}to * by dn="cn=admin,${BASE_DN}" write by dn="cn=readonly,${BASE_DN}" read by * none
EOF

    if [ -n "$(ldapsearch -LLL -x -H ldap://127.0.0.1 -b "$BASE_DN" '(uid=bouchmel)' dn 2>/dev/null)" ]; then
        echo "[openldap] FATAL: anonymous read still permitted — ACL did not apply"
        exit 1
    fi

    pkill slapd
    while pgrep slapd >/dev/null; do sleep 0.2; done

    touch /var/lib/ldap/.fex-seeded
    echo "[openldap] seeded OK"
fi

echo "[openldap] serving ${BASE_DN} on :389"
exec slapd -h "ldap://0.0.0.0:389/ ldapi:///" -u openldap -g openldap -d "${LDAP_LOG_LEVEL:-256}"
