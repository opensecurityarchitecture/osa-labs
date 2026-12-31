#!/usr/bin/env bash
# at-work.sh WHO...    each of them works here, in the job of the first day, with a passkey that opens something.
# Whoever played the defender may have ended a contract, changed a job or replaced a passkey. The stages of this lab and of the labs on top of it call this.
# Nobody can bring back Hana, who keeps the records, or Dora, who starts the replacement of a key.
set -euo pipefail
export IN=${IN:-SP-010}   # the lab whose stage this is. Ines has a desk only in the labs on top of this one
as() { "$ROOT/lab" as "$@" </dev/null 2>&1; }
about() {   # the job, the manager, the first day, and a role that nobody has without that job
  python3 - "$ROOT/labs/SP-010" "$1" <<'PY'
import json, sys
from pathlib import Path
at = Path(sys.argv[1]); one = next(p for p in json.loads((at / "seed.json").read_text()) if p["who"] == sys.argv[2]); jobs = json.loads((at / "company.json").read_text())["jobs"]
print(one["job"], one["manager"], one["start"], jobs.get(one["job"], jobs[""])[-1], sep="|")
PY
}
back() {
  local who=$1 job manager start role got
  IFS='|' read -r job manager start role <<<"$(about "$who")"
  works() { as "$who" office enrol >/dev/null || true; got=$(as "$who" office open people) || true; grep -qF "\"$role\"" <<<"$got"; }   # somebody who has keys keeps them
  ! works || return 0
  as hana office hire "$who" "$job" "$manager" "$start" >/dev/null || true   # refused while the contract runs
  as hana office move "$who" "$job" >/dev/null || true
  [ "$role" != identity-admin ] || bash "$ROOT/labs/SP-010/again.sh" administrators >/dev/null || true   # the people service can't give this role
  ! works || return 0
  as dora office reset "$who" >/dev/null || true; as "$manager" office confirm "$who" >/dev/null || true
  ! works || return 0
  echo "$who can't work as $job. The people service says: ${got:0:120}" >&2; return 1
}
at=() bad=0
for who in "$@"; do back "$who" & at+=($!); done
for one in "${at[@]}"; do wait "$one" || bad=1; done
exit "$bad"
