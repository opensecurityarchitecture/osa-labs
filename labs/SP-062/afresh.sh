#!/usr/bin/env bash
# Puts the lab back to its first day: the staff list, the files, the links, the cases and the mailboxes outside. The locked records stay. The tests and the scenarios begin with it.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); L=${LAB_HOME:=$HOME/.osa-labs}/sp-062; E=$LAB_HOME/evidence/sp-062; ALL=(data routes outside cases watch)
for s in "${ALL[@]}"; do echo "osa-sp-062-$s-1"; done | xargs docker stop -t 1 >/dev/null
find "$L/state" "$L/says" -type f -delete; python3 -B "$HERE/helpers.py" "$L"; chmod 644 "$L"/lab/*
mkdir -p "$E/before"; for f in data/data routes/routes cases/cases watch/alerts watch/watch; do cat "$E/$f.jsonl" >> "$E/before/$(basename "$f").jsonl"; : > "$E/$f.jsonl"; done   # each round counts its own records, and the old ones are kept beside them
SINCE=$(date -u +%Y-%m-%dT%H:%M:%SZ)
for s in "${ALL[@]}"; do echo "osa-sp-062-$s-1"; done | xargs docker start >/dev/null
for s in "${ALL[@]}"; do
  for _ in $(seq 100); do docker logs --since "$SINCE" "osa-sp-062-$s-1" 2>&1 | grep "$s is ready" >/dev/null && continue 2; sleep 0.2; done; echo "$s isn't back: docker logs osa-sp-062-$s-1" >&2; exit 1
done
