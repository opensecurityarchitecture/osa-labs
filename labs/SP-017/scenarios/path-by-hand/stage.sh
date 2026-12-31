#!/usr/bin/env bash
# Sets the stage for a round: the firewall has the approved rules and no other, and nothing is cut off. `stage.sh after` does the same.
set -euo pipefail
export IN=SP-017
bash "$ROOT/labs/SP-017/as-approved.sh"
got=$("$ROOT/lab" as nils zones again </dev/null 2>&1) || { echo "Nils can't load the approved rules again: ${got:0:200}" >&2; exit 1; }
got=$(bash "$ROOT/labs/SP-017/scenarios/path-by-hand/event.sh" knock) || { echo "between the two test machines, $got" >&2; exit 1; }
