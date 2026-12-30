#!/usr/bin/env bash
# Sets the stage for a round: the group `report-readers` lies inside `rule-writers`, as somebody left it long ago, and Pia has no account. `stage.sh after` takes the account and both groups away, because one of them holds a critical right that isn't on the register.
set -euo pipefail
export IN=SP-071; P=$LAB_HOME/evidence/sp-071/oversight/paths.json
desk() { "$ROOT/lab" as "$@" </dev/null 2>&1; }
agreed() {
  local n; n=$(desk mei-critical critical request "$@" | grep -oE 'request [0-9]+' | grep -oE '[0-9]+') || return 0   # no number: it is like that already
  desk ines-critical critical approve "$n" >/dev/null
  for _ in $(seq 30); do ! desk mei-critical critical status "$n" | grep -qE 'It ran|It stopped|Refused' || return 0; sleep 1; done
}
if [ "${1:-}" = after ]; then
  agreed 'The round is over' accounts/pia.json= groups/report-readers.json= groups/rule-writers.json= rules/rule-writers.hcl=
  for _ in $(seq 40); do grep -qE 'account pia|rule-writers' "$P" || exit 0; sleep 1; done
  echo "a path from the round is still there" >&2; exit 1
fi
agreed 'Groups for reports and rules' 'rules/rule-writers.hcl=path "sys/policies/acl/*" { capabilities = ["update"] }' 'groups/report-readers.json={"rules": [], "groups": []}' 'groups/rule-writers.json={"rules": ["rule-writers"], "groups": ["report-readers"]}'
[ -z "$(desk mei bao read identity/entity/name/pia | grep -F policies)" ] || agreed 'Pia needs no account' accounts/pia.json=
for _ in $(seq 40); do grep -q 'account pia' "$P" || exit 0; sleep 1; done
echo "Pia still has a path to a critical right" >&2; exit 1
