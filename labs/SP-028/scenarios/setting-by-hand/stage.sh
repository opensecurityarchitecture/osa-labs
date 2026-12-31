#!/usr/bin/env bash
# Sets the stage for a round: every setting of production is as the code says. `stage.sh after` does the same.
set -euo pipefail
exec bash "$ROOT/labs/SP-028/scenarios/emergency-by-hand/stage.sh" "$@"
