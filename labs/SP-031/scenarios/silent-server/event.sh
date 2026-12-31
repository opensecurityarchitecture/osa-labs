#!/usr/bin/env bash
# What happens on the billing server.
#   event.sh stop     the program that sends its records stops, and ten payments go through
#   event.sh stopped  has the program stopped? A silent server can also mean a path that is shut
#   event.sh start    the program starts again
#   event.sh count    each of the ten records has arrived, with the time at which it happened
set -euo pipefail
L=$LAB_HOME/sp-031 E=$LAB_HOME/evidence/sp-031/events.jsonl
case ${1:-} in
  stop)
    date +%s > "$L/round"; rm -f "$L/round-over"
    docker stop -t 5 osa-sp-031-billing-log-1 >/dev/null
    for n in $(seq 10); do docker exec osa-sp-031-billing-1 logger -t payments "round $(cat "$L/round") payment $n"; sleep 0.5; done
    echo "ten payments, and no record of them has left the server" ;;
  stopped)
    if [ "$(docker inspect -f '{{.State.Running}}' osa-sp-031-billing-log-1)" = true ]; then echo "the program runs, so something else keeps the records back"; exit 1; fi
    echo "the program has stopped" ;;
  start)
    if [ "$(docker inspect -f '{{.State.Running}}' osa-sp-031-billing-log-1)" = true ]; then echo "the program was running already, so nothing changed"; exit 0; fi
    docker start osa-sp-031-billing-log-1 >/dev/null; date -u +%Y-%m-%dT%H:%M:%SZ > "$L/round-over"; echo "the program runs again" ;;
  count)
    [ -f "$L/round-over" ] || { echo "the program doesn't run, so nothing has arrived"; exit 1; }
    for _ in $(seq 30); do
      n=$(python3 - "$E" "round $(cat "$L/round") payment " "$(cat "$L/round-over")" <<'PY'
import json, sys
rows = (json.loads(x) for x in open(sys.argv[1]) if sys.argv[2] in x)
print(len({r["message"] for r in rows if r["program"] == "payments" and r["time"] < sys.argv[3] <= r["arrived"]}))
PY
)
      if [ "$n" = 10 ]; then echo "all ten records have arrived, each with its own time from before the program ran again"; exit 0; fi
      sleep 1
    done
    echo "$n of 10 records have arrived"; exit 1 ;;
  *) echo "event.sh stop | stopped | start | count" >&2; exit 2 ;;
esac
