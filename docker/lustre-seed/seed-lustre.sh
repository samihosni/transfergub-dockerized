#!/bin/sh
# Seeds the Lustre stand-in with per-user 0700 directories (chowned to the lister's NSS uids/gids)
# so POSIX ACLs are GENUINELY enforced when the setuid lister serves files AS the accessing user,
# plus a world-readable /public. Real Lustre can't be mounted in a container, so /mnt/remote_tmp is a
# named volume; the StarFish mock indexes it and the setuid lister reads/serves from it.
# uids/gids MUST match docker/storage-broker/Dockerfile's baked NSS.
set -eu

BASE="${LUSTRE_BASE:-/mnt/remote_tmp}"

seed_user() {  # <user> <uid> <primary-gid>
    d="$BASE/${1}_dir"
    mkdir -p "$d/reports" "$d/data"
    echo "Hello from $1 via FEX Transfer HUB (docker demo seed)" > "$d/welcome.txt"
    echo "Sample report for $1." > "$d/reports/report-1.txt"
    echo "Notes for $1." > "$d/notes.txt"
    # a ~1 MiB binary so folder-archive / size checks have something real
    dd if=/dev/urandom of="$d/data/dataset.bin" bs=1024 count=1024 >/dev/null 2>&1 || \
        dd if=/dev/zero of="$d/data/dataset.bin" bs=1024 count=1024 >/dev/null 2>&1
    chown -R "$2:$3" "$d"
    chmod 700 "$d"          # only the owner — as served setuid by the lister — can read it
}
seed_user elhosni  5001 50001
seed_user bouchmel 5002 50000
seed_user pieles   5003 50000
seed_user 3puser   5004 50100
seed_user saabuser 5005 50101

# world-readable shared area (any authenticated user's setuid read succeeds)
mkdir -p "$BASE/public"
[ -f "$BASE/public/readme.txt" ] || echo "public sample on Lustre" > "$BASE/public/readme.txt"
chown -R 0:0 "$BASE/public"; chmod -R a+rX "$BASE/public"

# txhub share root: root-owned 0711 — traversable by all (so recipients can reach a
# share they're ACL-granted) but NOT listable (shares stay unenumerable). The lister
# creates per-share <id> dirs under here as root. Prod provisions this per real Lustre volume.
mkdir -p "$BASE/txhub_shares"
chown 0:0 "$BASE/txhub_shares"; chmod 711 "$BASE/txhub_shares"

chmod 755 "$BASE"          # base must be traversable so the lister can reach the user dirs
echo "[lustre-seed] seeded under $BASE: $(ls -A "$BASE")"
