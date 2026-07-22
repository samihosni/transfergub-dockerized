#!/bin/sh
# Seeds the Lustre stand-in volume with a per-user directory + sample files.
# Real Lustre can't be mounted in a container, so /mnt/remote_tmp is a plain
# named volume shared by the apihub-adjacent services. fex-sync indexes these
# dirs into Mongo (owner = <user>@AD_DOMAIN); the datamover serves /dl/ off them.
set -eu

BASE="${LUSTRE_BASE:-/mnt/remote_tmp}"
USERS="${FEX_USERS:-elhosni,bouchmel,3puser}"

for u in $(echo "$USERS" | tr ',' ' '); do
    d="$BASE/${u}_dir"
    mkdir -p "$d/reports" "$d/data"
    echo "Hello from $u via FEX Transfer HUB (docker demo seed)" > "$d/welcome.txt"
    echo "Sample report for $u." > "$d/reports/report-1.txt"
    echo "Notes for $u." > "$d/notes.txt"
    # a ~1 MiB binary so folder-archive / range downloads have something real
    dd if=/dev/urandom of="$d/data/dataset.bin" bs=1024 count=1024 >/dev/null 2>&1 || \
        dd if=/dev/zero of="$d/data/dataset.bin" bs=1024 count=1024 >/dev/null 2>&1
done

# The datamover nginx serves /dl/ as its own user (Sami's stack has no setuid
# per-user serving), so make the tree world-readable.
chmod -R a+rX "$BASE"
echo "[lustre-seed] seeded under $BASE: $(ls "$BASE")"
