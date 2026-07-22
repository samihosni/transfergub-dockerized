# Test directory standing in for AD. Dev only.
FROM debian:12-slim

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        slapd ldap-utils \
        procps \
 && rm -rf /var/lib/apt/lists/* \
 # postinst creates a directory from the build-time hostname; the entrypoint
 # builds the real one on first boot from LDAP_DOMAIN.
 && rm -rf /etc/ldap/slapd.d/* /var/lib/ldap/*

COPY docker/openldap/ldif/       /ldif/
COPY docker/openldap/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 389
ENTRYPOINT ["/entrypoint.sh"]
