#!/usr/bin/env bash
# Sets the stage for a round: the travel application may not read salaries, and everybody on stage has a passkey. `stage.sh after` does the same.
set -euo pipefail
export IN=SP-032
desk() { "$ROOT/lab" as "$@" </dev/null 2>&1; }
wide() { desk ines sso apps > "$LAB_HOME/sp-032/apps-now" && python3 - "$LAB_HOME/sp-032/apps-now" <<'PY'
import json, sys
text = open(sys.argv[1]).read()
sys.exit("salaries.read" not in json.loads(text[text.index("{"):])["applications"]["travel"]["scopes"])
PY
}
for who in ana ines noor; do desk "$who" office enrol >/dev/null || true; done
wide || exit 0
n=$(desk ines sso propose travel remove salaries.read 'The round is over' | grep -oE '"proposed": [0-9]+' | grep -oE '[0-9]+')
desk noor sso approve "$n" >/dev/null
for _ in $(seq 30); do wide || exit 0; sleep 1; done
echo "the travel application may still read salaries" >&2; exit 1
