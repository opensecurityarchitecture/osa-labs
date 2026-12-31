#!/usr/bin/env bash
# Sets the stage for a round: the group `report-readers` lies inside `rule-writers`, as somebody left it long ago, and Pia has no account. `stage.sh after` takes the account and both groups away, because one of them holds a critical right that isn't on the register.
set -euo pipefail
export IN=SP-071; P=$LAB_HOME/evidence/sp-071/oversight/paths.json
desk() { "$ROOT/lab" as "$@" </dev/null 2>&1; }
agreed() {
  local n got; got=$(desk mei-critical critical request "$@") || true
  n=$(sed -n 's/^request \([0-9]*\) is waiting.*/\1/p' <<<"$got")
  if [ -z "$n" ]; then ! grep -qF 'that is how it is already' <<<"$got" || return 0; echo "Mei can't ask for '$1': ${got:0:200}" >&2; exit 1; fi
  got=$(desk ines-critical critical approve "$n") || { echo "Ines can't approve request $n: ${got:0:200}" >&2; exit 1; }
  for _ in $(seq 30); do got=$(desk mei-critical critical status "$n") || true; ! grep -qF 'It ran' <<<"$got" || return 0; ! grep -qE 'It stopped|Refused' <<<"$got" || break; sleep 1; done
  echo "request $n didn't run: ${got:0:200}" >&2; exit 1
}
group() { desk mei bao read -field=id "identity/group/name/$1" | grep -oE '^[0-9a-f-]{36}(\.[[:alnum:]]+)?$'; }   # with the part of the service that it belongs to, if it has one
nested() { local id; id=$(group report-readers) && desk mei bao read -field=member_group_ids identity/group/name/rule-writers | grep -F "$id" >/dev/null; }
long_ago() { agreed 'Groups for reports and rules' 'rules/rule-writers.hcl=path "sys/policies/acl/*" { capabilities = ["update"] }' 'groups/report-readers.json={"rules": [], "groups": []}' 'groups/rule-writers.json={"rules": ["rule-writers"], "groups": ["report-readers"]}'; }
no_groups() {   # only what is there, since a request with something that isn't there is refused as a whole
  local what=()
  ! group report-readers >/dev/null || what+=(groups/report-readers.json=)
  ! group rule-writers >/dev/null || what+=(groups/rule-writers.json=)
  ! desk mei bao policy read rule-writers | grep -F 'sys/policies' >/dev/null || what+=(rules/rule-writers.hcl=)
  [ ${#what[@]} = 0 ] || agreed 'The round is over: the groups' "${what[@]}"
}
# Omar may have frozen every critical action. The two custodians lift that
AREA='' "$ROOT/lab" as omar bao read auth/workflow/certs/critical-actions </dev/null >/dev/null 2>&1 || got=$(bash "$ROOT/labs/SP-071/custodians.sh" 2>&1) || { echo "the custodians can't lift the freeze: ${got:0:200}" >&2; exit 1; }
if [ "${1:-}" = after ]; then
  agreed 'The round is over: the account' accounts/pia.json=   # by itself, since the response has often taken it away
  no_groups
  for _ in $(seq 40); do grep -qE 'account pia|rule-writers' "$P" || exit 0; sleep 1; done
  echo "a path from the round is still there" >&2; exit 1
fi
long_ago
nested || { no_groups; long_ago; nested || { echo "report-readers doesn't lie inside rule-writers" >&2; exit 1; }; }   # a group that was deleted and made again is another one, and the old one is gone from the list
agreed 'Pia needs no account' accounts/pia.json=
for _ in $(seq 40); do grep -q 'account pia' "$P" || exit 0; sleep 1; done
echo "Pia still has a path to a critical right" >&2; exit 1
