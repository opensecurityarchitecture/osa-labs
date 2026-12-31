#!/usr/bin/env bash
# Sets the stage for a round: the billing server writes and sends its records, and Ana's laptop is on the network. `stage.sh after` does the same.
set -euo pipefail
docker start osa-sp-031-billing-log-1 >/dev/null
docker exec osa-sp-031-billing-1 sh -c 'pidof syslogd >/dev/null || syslogd -O /var/log/machine/messages -s 2000 -b 2'   # Mei may have stopped it, as root
export IN=SP-031; off=$("$ROOT/lab" as omar soc isolated </dev/null 2>&1) || true
if grep -qF '"laptop-2"' <<<"$off"; then off=$("$ROOT/lab" as omar soc release laptop-2 </dev/null 2>&1) || { echo "Omar can't let laptop-2 back: ${off:0:200}" >&2; exit 1; }; fi
if [ "${1:-}" != after ]; then   # an alert reaches the queue up to a minute after the silence, so the one of an earlier round has to land first
  python3 - "$LAB_HOME/evidence/sp-031/events.jsonl" <<'PY'
import calendar, json, sys, time
from collections import deque
from pathlib import Path
file = Path(sys.argv[1]); lines = deque(open(file), 5000) if file.exists() else []
rows = [json.loads(x) for x in lines if '"source-silent"' in x and '"billing"' in x]
last = calendar.timegm(time.strptime(rows[-1]["time"][:19], "%Y-%m-%dT%H:%M:%S")) if rows else 0
time.sleep(max(0, last + 80 - time.time()))
PY
fi
heard() { python3 -c 'import json, sys; sys.exit(json.load(open(sys.argv[1]))["billing"]["quiet"])' "$LAB_HOME/evidence/sp-031/sources.json"; }
for _ in $(seq 60); do sleep 3; ! heard || exit 0; done   # three seconds first, since the list may be from before the start
echo "the billing server is still silent" >&2; exit 1
