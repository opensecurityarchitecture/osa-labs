#!/usr/bin/env bash
# Sets the stage for a round: production is as the code says, and neither of them turns an address away. `stage.sh after` does the same.
set -euo pipefail
export IN=SP-028
desk() { "$ROOT/lab" as "$@" </dev/null 2>&1; }
grep -qF '203.0.113.66' <<<"$(desk omar pipeline production)" || exit 0
desk ana pipeline propose 'The address may come in again' "settings.json=$(cat "$ROOT/labs/SP-028/seed/infrastructure/settings.json")" "notes/$(date -u +%Y%m%dT%H%M%S).md=The emergency is over" >/dev/null
desk ines pipeline review last >/dev/null
desk ana pipeline merge last >/dev/null
for _ in $(seq 60); do sleep 3; grep -qF '203.0.113.66' <<<"$(desk omar pipeline production)" || exit 0; done
echo "production still turns the address away" >&2; exit 1
