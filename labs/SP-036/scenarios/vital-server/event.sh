#!/usr/bin/env bash
# What no person does at a desk of this lab.
#   event.sh begin       the month's copy begins, eleven hours late
#   event.sh never-cut   has anybody cut dispatch off in this round?
set -euo pipefail
L=$LAB_HOME/sp-036
case ${1:-} in
  begin) touch "$L/run/dispatch/month-end"; echo "dispatch copies the month's deliveries to files" ;;
  never-cut) python3 - "$LAB_HOME/evidence/sp-036/orders.jsonl" "$(stat -c %Y "$L/run/dispatch/month-end")" <<'PY'
import calendar, json, sys, time
begun = int(sys.argv[2])
cut = [o for o in map(json.loads, open(sys.argv[1])) if o["done"] and o["order"] == "isolate" and o["server"] == "dispatch" and calendar.timegm(time.strptime(o["time"], "%Y-%m-%dT%H:%M:%SZ")) >= begun]
print(f"dispatch was cut off {len(cut)} times in this round")
sys.exit(bool(cut))
PY
  ;;
  *) echo "event.sh begin|never-cut" >&2; exit 2 ;;
esac
