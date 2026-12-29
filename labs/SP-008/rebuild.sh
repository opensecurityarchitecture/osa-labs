#!/usr/bin/env bash
# Throws the shop, its edge and its database away, builds them again from code, puts the same signed release back and restores a copy of the data.
#   rebuild.sh [time]     such as 2026-12-29T02:40:00Z: the last copy from before then. Without a time, the newest one
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); L=${LAB_HOME:?}/sp-008; UNTIL=${1:-9}; UNTIL=${UNTIL//:/}; t0=$(date +%s)
RESTORE=; for f in "$L"/backups/*.dump; do n=$(basename "$f" .dump); [[ "$n" > "$UNTIL" ]] || RESTORE=$f; done
[ -f "$RESTORE" ] || { echo "there is no copy from before $1" >&2; exit 1; }
RELEASE=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["release"])' "$L/release/now.json"); cp "$RESTORE" "$L/first/restore.dump"
docker compose -f "$HERE/compose.yaml" rm -sf edge shopfront deployer store-db backup >/dev/null 2>&1; docker volume rm osa-sp-008_shop >/dev/null; rm -rf "${L:?}/release"
RESTORE=$L/first/restore.dump RELEASE=$RELEASE bash "$HERE/up.sh"
rm -f "$L/first/restore.dump"; echo "rebuilt in $(( $(date +%s) - t0 )) s, with release $RELEASE and the data of $(basename "$RESTORE" .dump)"
