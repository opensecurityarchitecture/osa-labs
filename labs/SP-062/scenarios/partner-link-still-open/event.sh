#!/usr/bin/env bash
# A link from the spring, from before links had an end. Only the lab can still make one.
set -euo pipefail
[ "${1:-}" = old-link ] || { echo "event.sh old-link" >&2; exit 2; }
C=osa-sp-062-routes-1; docker stop -t 1 "$C" >/dev/null; SINCE=$(date -u +%Y-%m-%dT%H:%M:%SZ)
python3 - "$LAB_HOME/sp-062/state/routes/routes.json" <<'PY'
import json, pathlib, sys
file = pathlib.Path(sys.argv[1])
state = json.loads(file.read_text()) if file.exists() else {"links": [], "folder": []}
state["links"].append({"n": len(state["links"]) + 1, "by": "paul", "to": "vera", "set": "prices", "class": "critical", "text": "prices/1: the price list of the spring", "copy": False, "since": "2026-04-14T09:12:00Z", "ends": ""})
file.write_text(json.dumps(state, indent=1))
PY
docker start "$C" >/dev/null
for _ in $(seq 60); do docker logs --since "$SINCE" "$C" 2>&1 | grep "routes is ready" >/dev/null && { sleep 0.5; echo "the link of 14 April is there"; exit 0; }; sleep 0.2; done
echo "routes isn't back" >&2; exit 1
