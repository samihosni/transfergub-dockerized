# Privileged directory lister (setuid-per-request). Runs as ROOT: it must setgroups/setgid/
# setuid to the requesting user before reading, so the KERNEL enforces access. Kept minimal and on
# the isolated internal network only.
#
# DEV identity: the demo users/groups are baked into NSS here so getpwnam/getgrouplist resolve them
# and match the uids the nfs-seed / lustre-seed chown onto /home, /shared and the Lustre dirs. Groups
# mirror the OpenLDAP realm (hpe-access:50000, za-access:50001, 3p-users:50100). In PROD this image
# would instead join AD via SSSD (drop these groupadd/useradd lines) — the lister code is identical.
FROM python:3.12-slim

RUN set -eux; \
    groupadd -g 50000 hpe-access; \
    groupadd -g 50001 za-access; \
    groupadd -g 50100 3p-users; \
    useradd -u 5001 -g 50001 -M -N -s /usr/sbin/nologin elhosni; \
    useradd -u 5002 -g 50000 -G za-access -M -N -s /usr/sbin/nologin bouchmel; \
    useradd -u 5003 -g 50000 -M -N -s /usr/sbin/nologin pieles; \
    useradd -u 5004 -g 50100 -M -N -s /usr/sbin/nologin 3puser

COPY docker/nfs-lister/lister.py /opt/lister.py

# Stays root on purpose (needs CAP_SETUID/CAP_SETGID, which root holds by default in Docker).
CMD ["python3", "/opt/lister.py"]
