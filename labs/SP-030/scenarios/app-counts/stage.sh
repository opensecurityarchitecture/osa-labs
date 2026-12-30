#!/usr/bin/env bash
# Sets the stage for a round: Lea has a passkey and can read their own orders. `stage.sh after` does the same.
set -euo pipefail
export IN=SP-030
desk() { "$ROOT/lab" as "$@" </dev/null 2>&1; }
desk omar api allow person lea >/dev/null || true
if [ "${1:-}" != after ]; then   # the watch raises this alert once in five minutes for each client, so a round right after another one waits for its turn
  python3 - "$LAB_HOME/evidence/sp-030/alerts.jsonl" <<'PY'
import calendar, json, sys, time
from pathlib import Path
file = Path(sys.argv[1]); rows = [json.loads(x) for x in file.read_text().splitlines()[-200:] if x.startswith("{")] if file.exists() else []
last = max((calendar.timegm(time.strptime(r["time"], "%Y-%m-%dT%H:%M:%SZ")) for r in rows if r.get("alert") == "a client is refused again and again" and r.get("client") == "shop-app"), default=0)
time.sleep(max(0, last + 305 - time.time()))
PY
fi
desk lea api enrol >/dev/null || true
for _ in $(seq 10); do ! desk lea api orders 1 | grep -F '"order"' >/dev/null || exit 0; sleep 3; done
echo "Lea can't read their orders" >&2; exit 1
