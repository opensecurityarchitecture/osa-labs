#!/usr/bin/env bash
# Puts the lab back to its first day: every system runs 1.4.0, the news has one flaw and nobody attacks it. The tests and the scenarios begin with it.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); L=${LAB_HOME:=$HOME/.osa-labs}/sp-038
at() { docker "$1" "${@:2}" >/dev/null; }
at stop -t 1 osa-sp-038-new-1-1 osa-sp-038-findings-1 osa-sp-038-patch-1
cp "$HERE"/news/*.json "$L/news/"; rm -f "$L/state/findings/findings.json" "$L/state/patch/patch.json" "$L/maker/lab-greeting-1.5.2.apk"
for s in web-1 web-2 app-1 app-2 app-3 ring-1 ring-2; do rm -f "$L/state/$s"/{no-restart,settings.json,requests.jsonl} "$L/state/$s/root/usr/share/lab/extra.py"; done
at start osa-sp-038-findings-1 osa-sp-038-patch-1
for _ in $(seq 60); do
  sleep 2; python3 - "$L/state/findings/findings.json" <<'PY' && exit 0
import json, sys
try:
    have = json.load(open(sys.argv[1]))
except (OSError, ValueError):
    sys.exit(1)
sys.exit(sum((s.get("running") or {}).get("lab-greeting") == "1.4.0" for s in have["systems"].values()) < 7 or len(have["findings"]) < 7)
PY
done
echo "the systems aren't back on 1.4.0: docker logs osa-sp-038-patch-1" >&2; exit 1
