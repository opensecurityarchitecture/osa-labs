#!/usr/bin/env bash
# Sets the stage for a round: the lab is as on its first day. `stage.sh after` does the same.
set -euo pipefail
exec bash "$ROOT/labs/SP-047/afresh.sh"
