#!/usr/bin/env bash
# Puts the lab back to its first day: no case, no guest, no server cut off, and every disk as it was released. The evidence stays, since it's locked. The tests and the scenarios begin with it.
set -euo pipefail
L=${LAB_HOME:=$HOME/.osa-labs}/sp-036; E=$LAB_HOME/evidence/sp-036; ALL=(cases channel response-signin company-signin containment watcher dispatch quotes files status)
for s in "${ALL[@]}"; do echo "osa-sp-036-$s-1"; done | xargs docker stop -t 1 >/dev/null
find "$L/state" -type f -delete; find "$L/disks" "$L/run" -mindepth 2 -delete; find "$E" -maxdepth 1 -name 'case-*.jsonl' -delete
SINCE=$(date -u +%Y-%m-%dT%H:%M:%SZ)
for s in "${ALL[@]}"; do echo "osa-sp-036-$s-1"; done | xargs docker start >/dev/null
for s in "${ALL[@]}"; do
  for _ in $(seq 100); do docker logs --since "$SINCE" "osa-sp-036-$s-1" 2>&1 | grep "$s is ready" >/dev/null && continue 2; sleep 0.2; done; echo "$s isn't back: docker logs osa-sp-036-$s-1" >&2; exit 1
done
