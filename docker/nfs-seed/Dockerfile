# One-shot init that seeds the dev stand-in for the NetApp NFS mounts (/home, /shared) into their
# volumes with realistic ownership/modes, so the setuid lister has something to enforce against.
FROM alpine:3.20
COPY docker/nfs-seed/seed-nfs.sh /seed-nfs.sh
RUN chmod +x /seed-nfs.sh
CMD ["/seed-nfs.sh"]
