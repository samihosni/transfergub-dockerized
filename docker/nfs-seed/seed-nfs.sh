#!/bin/sh
# Seed the dev stand-in for the two NetApp NFS mounts, with ownership/modes that exercise the
# setuid lister's kernel-enforced access (uids/gids match docker/storage-broker/Dockerfile):
#   /home/<user>   0700  owned <uid>:<primary-gid>  -> only that user can list it
#   /shared/hpe    2770  root:hpe-access            -> hpe-access members only (bouchmel, pieles)
#   /shared/za     2770  root:za-access             -> za-access members only (elhosni; bouchmel via
#                                                       its supplementary group)
#   /shared/{apps,modules} 0755 root:root           -> world-readable
# Runs as root; chown by numeric id so the groups need not exist in THIS image.
set -eu

HPE=50000; ZA=50001; THALES=50100; SAAB=50101

# ── /home : per-user homes (0700 — only that user, served setuid, can read) ──
chmod 755 /home
seed_home() {  # <user> <uid> <primary-gid>
    d="/home/$1"
    mkdir -p "$d/projects"
    [ -f "$d/notes.txt" ]          || echo "private notes for $1" > "$d/notes.txt"
    [ -f "$d/projects/readme.md" ] || echo "# $1's projects"      > "$d/projects/readme.md"
    chown -R "$2:$3" "$d"
    chmod 700 "$d"
}
seed_home elhosni  5001 "$ZA"
seed_home bouchmel 5002 "$HPE"
seed_home pieles   5003 "$HPE"
seed_home 3puser   5004 "$THALES"
seed_home saabuser 5005 "$SAAB"

# ── /shared : group-gated setgid tree ──────────────────────────────────────
mkdir -p /shared/apps /shared/modules /shared/hpe /shared/za
chown 0:0 /shared; chmod 755 /shared

[ -f /shared/readme.txt ] || echo "shared area" > /shared/readme.txt
chown 0:0 /shared/readme.txt; chmod 644 /shared/readme.txt

for d in apps modules; do
    chown 0:0 "/shared/$d"; chmod 755 "/shared/$d"
    [ -f "/shared/$d/index.txt" ] || echo "$d listing" > "/shared/$d/index.txt"
    chown 0:0 "/shared/$d/index.txt"
done

# hpe-access group area
[ -f /shared/hpe/roadmap.txt ] || echo "hpe roadmap" > /shared/hpe/roadmap.txt
chown -R 0:"$HPE" /shared/hpe; chmod 2770 /shared/hpe; chmod 640 /shared/hpe/roadmap.txt

# za-access group area
[ -f /shared/za/plan.txt ] || echo "za plan" > /shared/za/plan.txt
chown -R 0:"$ZA" /shared/za; chmod 2770 /shared/za; chmod 640 /shared/za/plan.txt

echo "nfs-seed: done"
ls -aln /home /shared
