#!/usr/bin/env bash
# Generate docker/.env from .env.example, filling every `replace-with-*`
# placeholder with a fresh random value. Refuses to clobber an existing .env
# unless called with --force.
set -euo pipefail
cd "$(dirname "$0")"

DEST=.env
if [[ -f "$DEST" && "${1:-}" != "--force" ]]; then
    echo "$DEST already exists; refusing to overwrite (use --force to regenerate)." >&2
    exit 1
fi

rand() { python3 -c "import secrets; print(secrets.token_hex(24))"; }

cp .env.example "$DEST"

# Replace each distinct placeholder with its own random value.
while IFS= read -r ph; do
    val="$(rand)"
    # portable in-place sed (BSD/macOS + GNU)
    sed -i.bak "s|${ph}|${val}|" "$DEST"
done < <(grep -o 'replace-with-[a-z0-9-]*' "$DEST" | sort -u)
rm -f "$DEST.bak"

if grep -q 'replace-with-' "$DEST"; then
    echo "FATAL: a placeholder survived in $DEST:" >&2
    grep -o 'replace-with-[a-z0-9-]*' "$DEST" | sort -u >&2
    exit 1
fi

echo "Wrote $DEST with fresh secrets."
