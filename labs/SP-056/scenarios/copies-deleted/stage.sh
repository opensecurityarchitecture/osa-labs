#!/usr/bin/env bash
# Sets the stage for a round: the backup server and the vault have the same copies, the vault is closed, and the clean room is empty. `stage.sh after` does the same.
set -euo pipefail
export IN=SP-056
B=$LAB_HOME/sp-056/data/backup
does() { "$ROOT/lab" as "$1" vault "${@:2}" </dev/null 2>&1; }
if [ -d "$B/snapshots-away" ]; then find "$B/snapshots-away" -type f -exec mv -t "$B/repository/snapshots" {} +; fi
does sol close >/dev/null || true
does mei clear >/dev/null || true
does mei backup >/dev/null
does nia pull >/dev/null
got=$(does nia points); grep -qF '"arrived"' <<<"$got"
