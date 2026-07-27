# FEX WebDAV auth broker: SSSD joined to the directory (OpenLDAP in dev, AD in
# prod) + a tiny HTTP endpoint that validates HTTP Basic via PAM/pam_sss and
# checks share recipiency with apihub. Native WebDAV clients can't do OAuth2, so
# this is how a mount authenticates. Internal network only; never internet-facing.
FROM debian:12-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        sssd sssd-ldap libnss-sss libpam-sss libpam-modules pamtester \
        python3 gettext-base ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# Route NSS passwd/group/shadow through SSSD so getpwnam/getgrouplist resolve
# directory identities (the same source the setuid lister uses).
RUN sed -ri 's/^(passwd:\s+).*/\1files sss/; s/^(group:\s+).*/\1files sss/; s/^(shadow:\s+).*/\1files sss/' /etc/nsswitch.conf

COPY docker/webdav-auth/pam-fex-webdav   /etc/pam.d/fex-webdav
COPY docker/webdav-auth/sssd.conf.tmpl   /etc/sssd/sssd.conf.tmpl
COPY docker/webdav-auth/authd.py         /opt/fex/authd.py
COPY docker/webdav-auth/pam_auth.py      /opt/fex/pam_auth.py
COPY docker/webdav-auth/entrypoint.sh    /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 8080
ENTRYPOINT ["/entrypoint.sh"]
