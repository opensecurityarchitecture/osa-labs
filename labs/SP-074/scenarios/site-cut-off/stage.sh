#!/usr/bin/env bash
# Sets the stage for a round: North is joined to the others and serves the customers, South follows it, and the changes reach the vault. `stage.sh after` does the same.
set -euo pipefail
export IN=SP-074
does() { "$ROOT/lab" as "$1" failover "${@:2}" </dev/null 2>&1; }
must() { local got; got=$(does "$@") || { echo "failover ${*:2}, as $1: $(tail -c 200 <<<"$got")" >&2; exit 1; }; }
soon() { local n=$1; shift; for _ in $(seq "$n"); do ! "$@" || return 0; sleep 2; done; echo "this never came true: $*" >&2; return 1; }
status() { does mei status > "$NOW" && grep -qF '"site"' "$NOW"; }
is() { grep -qF "$1" "$NOW"; }
well() {   # one database leads and two follow it, no order waits, and the outside checks are content
  status && python3 - "$NOW" <<'PY'
import json, sys
s = json.load(open(sys.argv[1]))
says = list(s.get("databases", {}).values())
sys.exit(not (len(says) == 3 and sum(d.startswith("leader, running") for d in says) == 1 and sum("streaming" in d for d in says) == 2 and any("sync_standby" in d for d in says) and not s["order"]))
PY
}
vault() { does mei copies | grep -F '"changes arrive": true' >/dev/null; }
move() {
  local got
  must mei-critical order "$1" --planned "a round begins at North"
  must ines-critical approve
  got=$(does mei watch) && grep -qF '"faults": []' <<<"$got" || { echo "the move to $1 stopped: $(tail -c 200 <<<"$got")" >&2; exit 1; }
}
NOW=$(mktemp); trap 'rm -f "$NOW"' EXIT
docker rm -f osa-front-desk >/dev/null 2>&1 || true
"$ROOT/lab" cut north --mend >/dev/null
does mei-critical withdraw >/dev/null || true   # an order that nobody approved waits for ten minutes
does mei watch >/dev/null || true               # and a move that was approved goes on to its end
soon 30 status
if is '"automatic repair": "off"'; then soon 20 does mei save >/dev/null; must ines merge; must mei repair; fi   # also after a move that stopped halfway
soon 60 well
if is '"site": "north"' && ! is '"north": 100'; then move south; soon 60 well; fi   # such a move leaves the customers waiting, and a move puts the traffic right
if is '"site": "south"'; then move north; soon 60 well; fi
soon 60 vault
status && is '"site": "north"' && is '"north": 100' || { echo "North doesn't serve the customers: $(grep -F -A 4 '"site"' "$NOW" | tr -d '\n')" >&2; exit 1; }
