#!/usr/bin/env bash
# Sets the stage for a round: the resolver and the program that ships its records run, no server is cut off, and Ana can open an approved site. `stage.sh after` does the same.
set -euo pipefail
bash "$ROOT/labs/SP-017/as-approved.sh"
docker start osa-sp-016-resolver-1 >/dev/null; docker restart -t 2 osa-sp-016-resolver-shipper-1 >/dev/null   # it shares the resolver's network, so it starts after it
for _ in $(seq 30); do ! IN=SP-016 "$ROOT/lab" as ana dmz open https://supplier.test/ </dev/null 2>&1 | grep -F 'This is supplier.test' >/dev/null || exit 0; sleep 2; done
echo "Ana can't open an approved site" >&2; exit 1
