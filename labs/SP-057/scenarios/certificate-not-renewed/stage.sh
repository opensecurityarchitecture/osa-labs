#!/usr/bin/env bash
# Sets the stage for a round: the orders service is in the issuer's register, and holds a certificate that has just been renewed. `stage.sh after` does the same.
set -euo pipefail
CALLS=$LAB_HOME/evidence/sp-057/calls.jsonl
python3 "$ROOT/services/identity/register.py" SP-057 >/dev/null
renewed() { grep -F 'spiffe://osa.test/orders' "$CALLS" | tail -1 | grep -qE '"result": 200, "seconds_left": (1[2-9][0-9]|[23][0-9][0-9])'; }
for _ in $(seq 90); do ! renewed || exit 0; sleep 1; done
echo "the orders service has no fresh certificate" >&2; exit 1
