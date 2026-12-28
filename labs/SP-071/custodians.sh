#!/usr/bin/env bash
# Two custodians put the gate in place, and lift a freeze the same way. Name one custodian to see it fail.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
exec bash "$HERE/../../services/keys/together.sh" "$HERE/plane/gate.py" "$HERE/plane/rules" "$@"
