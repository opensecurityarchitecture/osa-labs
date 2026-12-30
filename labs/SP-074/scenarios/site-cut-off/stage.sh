#!/usr/bin/env bash
# Sets the stage for a round: North is joined to the others and serves the customers, South follows it, and the changes reach the vault. `stage.sh after` does the same.
set -euo pipefail
export IN=SP-074
does() { "$ROOT/lab" as "$1" failover "${@:2}" </dev/null 2>&1; }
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
vault() { does mei copies | grep -qF '"changes arrive": true'; }
move_home() {
  does mei-critical order north --planned "a round begins at North" >/dev/null
  does ines-critical approve >/dev/null
  does mei watch >/dev/null
}
NOW=$(mktemp); trap 'rm -f "$NOW"' EXIT
docker rm -f osa-front-desk >/dev/null 2>&1 || true
"$ROOT/lab" cut north --mend >/dev/null
soon 30 status
if is '"site": "south"'; then
  if is '"automatic repair": "off"'; then soon 20 does mei save >/dev/null; does ines merge >/dev/null; does mei repair >/dev/null; fi
  soon 60 well
  move_home
fi
soon 60 well
soon 60 vault
status && is '"site": "north"'
