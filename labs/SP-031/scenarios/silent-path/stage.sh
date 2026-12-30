#!/usr/bin/env bash
# Sets the stage for a round: the billing server reaches the archive, and is heard there. `stage.sh after` does the same.
set -euo pipefail
python3 "$ROOT/base/network.py" mend billing.osa.test >/dev/null
exec bash "$ROOT/labs/SP-031/scenarios/silent-server/stage.sh" "$@"
