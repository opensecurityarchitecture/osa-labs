#!/usr/bin/env bash
# The firewalls let through what the main branch says: nothing is cut off, and the newest set is live, also after a step back to an older one.
# Whoever played the defender may have done either. The stages of SP-016 and SP-017 call this.
set -euo pipefail
at() { local got; got=$(IN=$1 "$ROOT/lab" as "${@:2}" </dev/null 2>&1) || { echo "${*:3}, as $2: ${got:0:200}" >&2; exit 1; }; }
cut_off() { python3 -c 'import json, sys; print(*json.load(open(sys.argv[1])), sep="\n")' "$1" 2>/dev/null || true; }   # no file: nobody was ever cut off
if grep -qx SP-016 "$LAB_HOME/current"; then for one in $(cut_off "$LAB_HOME/sp-016/state/outer/cut-off.json"); do at SP-016 omar dmz release "$one"; done; fi   # on both firewalls
for one in $(cut_off "$LAB_HOME/sp-017/state/zone-firewall/cut-off.json"); do at SP-017 omar zones release "$one"; done
if python3 - "$LAB_HOME/sp-017/state/policy/policy.json" <<'PY'
import json, sys
state = json.load(open(sys.argv[1])); main = (state["main"] or "")[:10]; made = [one["commit"] for one in state["sets"]]
sys.exit(not (main in made and made[-1] != main))   # a commit that the policy manager refused never went live, and has no set to go back to
PY
then at SP-017 nils zones rollback 'The round is over'; fi   # one more step back is the set from before
