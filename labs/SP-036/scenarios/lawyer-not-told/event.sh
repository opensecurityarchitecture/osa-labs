#!/usr/bin/env bash
# What only the authority can say.
#   event.sh in-time    did a report reach it in time, with the moment since when the company is aware?
set -euo pipefail
[ "${1:-}" = in-time ] || { echo "event.sh in-time" >&2; exit 2; }
exec python3 - "$LAB_HOME/evidence/sp-036/company/regulator/regulator.jsonl" "$LAB_HOME/sp-036/state/cases/cases.json" <<'PY'
import json, sys, time
case = max(json.load(open(sys.argv[2])).values(), key=lambda c: c["n"])
want, aware = ("gdpr", "uk-gdpr"), time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(case["aware"] or 0))
sent = {d: case["duties"][d] for d in want if case["duties"].get(d, {}).get("state") == "sent"}
got = {r["receipt"] for r in map(json.loads, open(sys.argv[1])) if r["what happened"] == case["title"] and r["aware since"] == aware}   # the reports of this case, and of no round before
there = [d for d, x in sent.items() if x["receipt"] in got]
print(f"arrived: {' and '.join(there) or 'nothing'}, with {min((x['to spare'] for x in sent.values()), default=0)} hours to spare")
sys.exit(not (len(there) == 2 and all(x["to spare"] > 0 for x in sent.values())))
PY
