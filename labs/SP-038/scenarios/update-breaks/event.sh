#!/usr/bin/env bash
# What only the patch service's own record can say.
#   event.sh only-test    did any system but the two test systems ever get the update with the mistake?
set -euo pipefail
[ "${1:-}" = only-test ] || { echo "event.sh only-test" >&2; exit 2; }
exec python3 - "$LAB_HOME/evidence/sp-038/rollouts.jsonl" "$LAB_HOME/sp-038/state/patch/patch.json" <<'PY'
import json, sys
n = {r["n"] for r in json.load(open(sys.argv[2]))["rollouts"]}
rows = [json.loads(x) for x in open(sys.argv[1])][-60:]
begun = max((i for i, r in enumerate(rows) if r.get("fetched") == "1.5.1"), default=0)
got = {s for r in rows[begun:] if r.get("version") == "1.5.1" for s in r.get("systems", [])}
print(f"{len(n)} rollouts. The update with the mistake went to: {', '.join(sorted(got)) or 'nobody'}")
sys.exit(got != {"ring-1", "ring-2"} or not any(r.get("done") == "1.5.0" for r in rows[begun:]))
PY
