#!/usr/bin/env bash
# What an old build machine does, which doesn't know the new policy.
#   event.sh build    makes release 9.1 and signs it with the older of the two algorithms alone
set -euo pipefail
[ "${1:-}" = build ] || { echo "event.sh build" >&2; exit 2; }
F=$LAB_HOME/sp-040/data/releases
IN=SP-040 "$ROOT/lab" as ana crypto sign 9.1 </dev/null >/dev/null
python3 - "$F/9.1/signatures.json" <<'PY'
import json, sys
from pathlib import Path
file = Path(sys.argv[1]); seals = json.loads(file.read_text())
new = file.with_suffix(".new"); new.write_text(json.dumps({k: v for k, v in seals.items() if not k.startswith("ML-DSA")}, indent=2) + "\n"); new.replace(file)
PY
echo "release 9.1 is ready, with one signature"
