# Privileged directory lister (setuid-per-request). Runs as ROOT: it must setgroups/setgid/
# setuid to the requesting user before reading, so the KERNEL enforces access. Kept minimal and on
# the isolated internal network only.
#
# DEV identity: the demo users/groups are baked into NSS here so getpwnam/getgrouplist resolve them
# and match the uids the nfs-seed / lustre-seed chown onto /home, /shared and the Lustre dirs. Groups
# mirror the OpenLDAP realm (hpe-access:50000, za-access:50001, grp-3pp-<partner>:50100+). In PROD this image
# would instead join AD via SSSD (drop these groupadd/useradd lines) — the lister code is identical.
FROM python:3.12-slim

# `acl` provides setfacl/getfacl — needed by the txhub namespace management (grants
# recipients traverse+read on a share's namespace dir). In prod the Lustre client must
# be mounted with the `acl` option so these ACLs are honored.
# `bzip2 xz-utils zstd` back the tar.bz2/tar.xz/tar.zst archive formats (gzip/tar ship
# with the base image); `zipstream-ng` streams zip (the Info-ZIP `zip` CLI cannot — it
# seeks to backpatch the central directory, so it needs a seekable file, not a pipe).
RUN apt-get update \
    && apt-get install -y --no-install-recommends acl bzip2 xz-utils zstd \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir zipstream-ng

RUN set -eux; \
    groupadd -g 50000 hpe-access; \
    groupadd -g 50001 za-access; \
    groupadd -g 50100 grp-3pp-thales; \
    groupadd -g 50101 grp-3pp-saab; \
    groupadd -g 50102 grp-3pp-bosch; \
    groupadd -g 50103 grp-3pp-continental; \
    groupadd -g 50104 grp-3pp-zf; \
    groupadd -g 50105 grp-3pp-magna; \
    groupadd -g 50106 grp-3pp-denso; \
    useradd -u 5001 -g 50001 -M -N -s /usr/sbin/nologin elhosni; \
    useradd -u 5002 -g 50000 -G za-access -M -N -s /usr/sbin/nologin bouchmel; \
    useradd -u 5003 -g 50000 -M -N -s /usr/sbin/nologin pieles; \
    useradd -u 5004 -g 50100 -M -N -s /usr/sbin/nologin 3puser; \
    useradd -u 5005 -g 50101 -M -N -s /usr/sbin/nologin saabuser; \
    useradd -u 5006 -g 50100 -M -N -s /usr/sbin/nologin amayer; \
    useradd -u 5007 -g 50101 -M -N -s /usr/sbin/nologin blindqvist; \
    useradd -u 5008 -g 50102 -M -N -s /usr/sbin/nologin cschmidt; \
    useradd -u 5009 -g 50102 -M -N -s /usr/sbin/nologin dweber; \
    useradd -u 5010 -g 50103 -M -N -s /usr/sbin/nologin efischer; \
    useradd -u 5011 -g 50103 -M -N -s /usr/sbin/nologin gmeyer; \
    useradd -u 5012 -g 50104 -M -N -s /usr/sbin/nologin hwagner; \
    useradd -u 5013 -g 50104 -M -N -s /usr/sbin/nologin jbecker; \
    useradd -u 5014 -g 50105 -M -N -s /usr/sbin/nologin khoffmann; \
    useradd -u 5015 -g 50105 -M -N -s /usr/sbin/nologin lschulz; \
    useradd -u 5016 -g 50106 -M -N -s /usr/sbin/nologin mtanaka; \
    useradd -u 5017 -g 50106 -M -N -s /usr/sbin/nologin nsato

COPY docker/storage-broker/lister.py /opt/lister.py

# Stays root on purpose (needs CAP_SETUID/CAP_SETGID, which root holds by default in Docker).
CMD ["python3", "/opt/lister.py"]
