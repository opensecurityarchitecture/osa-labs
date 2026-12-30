#!/usr/bin/env bash
# Sets the stage for a round: the firewall has the approved rules and no other. `stage.sh after` does the same.
set -euo pipefail
export IN=SP-017
"$ROOT/lab" as nils zones again </dev/null >/dev/null 2>&1
bash "$ROOT/labs/SP-017/scenarios/path-by-hand/event.sh" knock >/dev/null
