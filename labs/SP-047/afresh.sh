#!/usr/bin/env bash
# Puts the lab back to its first day: the registry, the releases, the tools' texts, the tickets and the orders. The locked log stays. The tests and the scenarios begin with it.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); L=${LAB_HOME:=$HOME/.osa-labs}/sp-047; ALL=(sessions gateway tickets orders mail parcels watch)
docker stop -t 1 osa-sp-047-helper-1 >/dev/null
for s in "${ALL[@]}"; do echo "osa-sp-047-$s-1"; done | xargs docker stop -t 1 >/dev/null
find "$L/state" -type f -delete; python3 -B "$HERE/helpers.py" "$L"; chmod 644 "$L"/lab/*
SINCE=$(date -u +%Y-%m-%dT%H:%M:%SZ)
for s in "${ALL[@]}"; do echo "osa-sp-047-$s-1"; done | xargs docker start >/dev/null
for s in "${ALL[@]}"; do
  for _ in $(seq 100); do docker logs --since "$SINCE" "osa-sp-047-$s-1" 2>&1 | grep "$s is ready" >/dev/null && continue 2; sleep 0.2; done; echo "$s isn't back: docker logs osa-sp-047-$s-1" >&2; exit 1
done
