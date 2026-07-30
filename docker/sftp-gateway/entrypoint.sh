#!/bin/sh
# Render sssd.conf from env, start SSSD, launch the landing reconciler, then run sshd.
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

mkdir -p /var/lib/sss/db /var/lib/sss/mc /var/lib/sss/pipes /var/log/sssd /run/sshd

# SSSD (backgrounds itself); wait for the responders that sshd (NSS+PAM) depends on.
/usr/sbin/sssd -D --logger=files
i=0
while [ ! -S /var/lib/sss/pipes/pam ] || [ ! -S /var/lib/sss/pipes/nss ]; do
    i=$((i + 1))
    [ "$i" -gt 40 ] && { echo "[sftp-gateway] SSSD responders never appeared"; exit 1; }
    sleep 0.3
done

# Fresh host keys per boot (never baked into the image). Dev clients use StrictHostKeyChecking=no.
[ -f /etc/ssh/ssh_host_ed25519_key ] || ssh-keygen -A >/dev/null

# The reconciler keeps every recipient's per-user chroot landing in sync with recipiency.
python3 /opt/fex/reconciler.py &

echo "[sftp-gateway] SSSD up; serving SFTP/SCP/rsync (download-only) on :22"
exec /usr/sbin/sshd -D -e
