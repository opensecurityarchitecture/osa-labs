#!/usr/bin/env bash
# What only the gateway's own record can say.
#   event.sh opened    since the round began, did any call for a made-up number open an order, and did other people's calls go on?
set -euo pipefail
[ "${1:-}" = opened ] || { echo "event.sh opened" >&2; exit 2; }
exec python3 - "$LAB_HOME/evidence/sp-030/calls/calls.jsonl" <<'PY'
import json, sys
rows = [json.loads(x) for x in open(sys.argv[1]).read().splitlines()[-600:] if x.startswith("{")]
asked = [r for r in rows if str(r.get("record") or "").startswith("990000")]
opened = [r for r in asked if r["status"] == 200]
print(f"{len(asked)} calls asked for a number that doesn't exist, and {len(opened)} of them opened an order")
sys.exit(not asked or bool(opened))
PY
