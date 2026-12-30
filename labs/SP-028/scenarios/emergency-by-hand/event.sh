#!/usr/bin/env bash
# What only production's own record can say.
#   event.sh shut    has the code run since the change by hand, and was the address turned away at every moment?
set -euo pipefail
[ "${1:-}" = shut ] || { echo "event.sh shut" >&2; exit 2; }
exec python3 - "$LAB_HOME/evidence/sp-028/production/production.jsonl" <<'PY'
import json, sys
rows = [json.loads(x) for x in open(sys.argv[1]) if '"/settings"' in x]
rows = [r for r in rows if r["answer"] == "done"]
began = max((n for n, r in enumerate(rows) if r["role"] == "console" and "203.0.113.66" in json.dumps(r["what"].get("settings"))), default=None)
if began is None:
    sys.exit("nobody has turned the address away by hand")
runs = [r for r in rows[began + 1:] if r["role"] == "deploy"]
if not runs:
    sys.exit("the code hasn't run since the change by hand, and its next run lets the address in")
let_in = [r["time"] for r in runs if "203.0.113.66" not in json.dumps(r["what"]["settings"].get("turned away", []))]
print(f"{len(runs)} runs of the code since the change by hand. " + (f"The address was let in again at {let_in[0]}" if let_in else "The address stayed out all the time"))
sys.exit(bool(let_in))
PY
