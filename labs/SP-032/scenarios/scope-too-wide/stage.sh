#!/usr/bin/env bash
# Sets the stage for a round: every application may read what it read on the first day, nobody's account is off, and everybody on stage has a passkey. `stage.sh after` does the same.
set -euo pipefail
export IN=SP-032
desk() { "$ROOT/lab" as "$@" </dev/null 2>&1; }
apart() {   # one line for each scope that an application has too many or too few
  desk ines sso apps > "$LAB_HOME/sp-032/apps-now" && python3 - "$LAB_HOME/sp-032/apps-now" "$ROOT/labs/SP-032/settings/applications.json" <<'PY'
import json, sys
text = open(sys.argv[1]).read()
now, first = json.loads(text[text.index("{"):])["applications"], json.load(open(sys.argv[2]))["applications"]
for app, about in first.items():
    for scope in sorted(set(now[app]["scopes"]) ^ set(about["scopes"])):
        print(app, "add" if scope in about["scopes"] else "remove", scope)
PY
}
desk omar sh -c 'for p in ana ines noor idris ravi; do sso allow $p; done' >/dev/null || true
bash "$ROOT/labs/SP-010/at-work.sh" ana ines noor
left=$(apart) || { echo "the list of applications can't be read" >&2; exit 1; }
[ -n "$left" ] || exit 0
while read -r app what scope; do
  got=$(desk ines sso propose "$app" "$what" "$scope" 'The round is over') || true
  n=$(sed -n 's/^.*"proposed": \([0-9]*\).*/\1/p' <<<"$got"); [ -n "$n" ] || { echo "Ines can't propose to $what $scope for $app: ${got:0:200}" >&2; exit 1; }
  got=$(desk noor sso approve "$n") || { echo "Noor can't approve change $n: ${got:0:200}" >&2; exit 1; }
done <<<"$left"
for _ in $(seq 30); do ! left=$(apart) || [ -n "$left" ] || exit 0; sleep 1; done
echo "still to put right: $left" >&2; exit 1
