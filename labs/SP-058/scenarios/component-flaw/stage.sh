#!/usr/bin/env bash
# Sets the stage for a round: nothing is blocked, no exception is in force, the till runs a release with greeting 1.4.0, and the feed is quiet.
# `stage.sh after` does the same, and then the feed has its usual advisory again.
set -euo pipefail
export IN=SP-058
NEWS=$LAB_HOME/sp-058/news/advisories.json
does() { "$ROOT/lab" as "$1" release "${@:2}" </dev/null 2>&1; }
gives() { local want=$1 got; shift; got=$(does "$@") || true; grep -qF "$want" <<<"$got"; }
must() { local want=$1 got; shift; got=$(does "$@") || true; grep -qF "$want" <<<"$got" || { echo "release ${*:2}, as $1: $got" >&2; exit 1; }; }
echo '[]' > "$NEWS"
does omar unblock greeting 1.4.0 >/dev/null
if gives 'is waiting' noor disallow greeting 1.5.0; then must 'in force' omar agree; fi
must approved ana fetch greeting 1.4.0
if ! gives 'greeting 1.4.0' ana now; then
  must 'is waiting' ana propose 'Greet the customer' greeting==1.4.0
  must 'The build starts now' ravi review last
  must 'is built and signed' ana wait
  must 'is written down' ravi approve last
  must running ana run last
fi
# The early version leaves our registry again, so that the next round has to ask for it
if gives 'is blocked' omar block greeting 1.5.0 'The end of a round'; then does omar unblock greeting 1.5.0 >/dev/null; fi
[ "${1:-before}" = before ] || rm -f "$NEWS"
