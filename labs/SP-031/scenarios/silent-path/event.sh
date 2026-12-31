#!/usr/bin/env bash
# What happens on the billing server while it has no way to the archive.
#   event.sh pay      ten payments go through
#   event.sh agent    does the program that sends the records run, and does it reach the archive?
#   event.sh count    each of the ten records has arrived, with the time at which it happened
set -euo pipefail
L=$LAB_HOME/sp-031
case ${1:-} in
  pay)
    date +%s > "$L/round"
    for n in $(seq 10); do docker exec osa-sp-031-billing-1 logger -t payments "round $(cat "$L/round") payment $n"; sleep 0.5; done
    echo "ten payments, and no record of them has left the server" ;;
  agent)
    [ "$(docker inspect -f '{{.State.Running}}' osa-sp-031-billing-log-1)" = true ] || { echo "the agent doesn't run"; exit 1; }
    if docker exec osa-sp-031-billing-1 timeout 3 bash -c '</dev/tcp/collector.osa.test/24224' 2>/dev/null; then echo "the agent runs, and it reaches the archive"; exit 1
    else echo "the agent runs, and it can't reach the archive: no answer from the network"; fi ;;
  count)
    for _ in $(seq 30); do
      n=$(python3 - "$LAB_HOME/evidence/sp-031/events.jsonl" "round $(cat "$L/round") payment " <<'PY'
import calendar, json, sys, time
at = lambda text: calendar.timegm(time.strptime(text[:19], "%Y-%m-%dT%H:%M:%S"))
rows = [json.loads(x) for x in open(sys.argv[1]) if sys.argv[2] in x]
print(len({r["message"] for r in rows if r["program"] == "payments" and at(r["arrived"]) - at(r["time"]) > 20}))
PY
)
      if [ "$n" = 10 ]; then echo "all ten records have arrived late, each with the time at which it happened"; exit 0; fi
      sleep 1
    done
    echo "$n of 10 records have arrived"; exit 1 ;;
  *) echo "event.sh pay | agent | count" >&2; exit 2 ;;
esac
