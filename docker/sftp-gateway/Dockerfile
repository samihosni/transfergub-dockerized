# FEX SFTP gateway: a hardened OpenSSH sshd that lets partners pull shares over
# SFTP / SCP / rsync. It authenticates the recipient's DIRECTORY password via
# pam_sss (SSSD → OpenLDAP in dev / AD in prod) and runs the session AS that user,
# so the kernel POSIX/NFS ACL enforces reads exactly like the setuid storage-broker
# (Amt-02). Each partner is chrooted into a per-user "My Shares" landing built by
# reconciler.py from recipiency. DOWNLOAD ONLY (read-only mounts) in this phase.
# Internal/datamover plane; the only exposed port is SSH (behind the F5 SSH VIP in prod).
FROM debian:12-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
        openssh-server openssh-sftp-server rsync \
        sssd sssd-ldap libnss-sss libpam-sss libpam-modules \
        python3 gettext-base ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && rm -f /etc/ssh/ssh_host_*   # host keys are generated fresh at first boot, never baked

# Resolve directory identities (uid/gid + group membership) through SSSD — the SAME
# identity source the setuid lister uses, so a username maps to the same POSIX identity.
RUN sed -ri 's/^(passwd:\s+).*/\1files sss/; s/^(group:\s+).*/\1files sss/; s/^(shadow:\s+).*/\1files sss/' /etc/nsswitch.conf

# The per-user chroots live here (root-owned; sshd requires the whole chain root-owned).
RUN mkdir -p /srv/sftp && chown root:root /srv/sftp && chmod 0755 /srv/sftp /srv

COPY docker/sftp-gateway/sshd_config       /etc/ssh/sshd_config
COPY docker/sftp-gateway/fex-sftp-shell    /usr/local/bin/fex-sftp-shell
COPY docker/sftp-gateway/pam-sshd          /etc/pam.d/sshd
COPY docker/sftp-gateway/sssd.conf.tmpl    /etc/sssd/sssd.conf.tmpl
COPY docker/sftp-gateway/reconciler.py     /opt/fex/reconciler.py
COPY docker/sftp-gateway/entrypoint.sh     /entrypoint.sh
RUN chmod +x /entrypoint.sh /usr/local/bin/fex-sftp-shell

EXPOSE 22
ENTRYPOINT ["/entrypoint.sh"]
