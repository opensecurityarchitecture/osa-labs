#!/usr/bin/env bash
# Sets the stage for a round: the pipelines run, every setting of production is as the code says, and it has no others. `stage.sh after` does the same.
set -euo pipefail
export IN=SP-028
CODE=$ROOT/labs/SP-028/seed/infrastructure/settings.json
desk() { "$ROOT/lab" as "$@" </dev/null 2>&1; }
does() { local got; got=$(desk "$@") || { echo "${*:2:2}, as $1: ${got:0:200}" >&2; exit 1; }; }
as_written() { desk omar pipeline production | sed -n 's/^settings: //p' | python3 -c 'import json, sys; sys.exit(json.load(sys.stdin) != json.load(open(sys.argv[1])))' "$CODE" 2>/dev/null; }
if [ -e "$LAB_HOME/sp-028/tokens-state/closed" ]; then does omar pipeline start; fi   # whoever played the defender may have stopped every pipeline
as_written && exit 0
does ana pipeline propose 'Production is as written again' "settings.json=$(cat "$CODE")" "notes/$(date -u +%Y%m%dT%H%M%S).md=The round is over"
does ines pipeline review last
does ana pipeline merge last
for _ in $(seq 60); do sleep 3; as_written && exit 0; done   # only a run of the code takes a setting away that somebody added by hand
echo "production isn't as the code says" >&2; exit 1
