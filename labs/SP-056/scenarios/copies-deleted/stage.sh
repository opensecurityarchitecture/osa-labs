#!/usr/bin/env bash
# Sets the stage for a round: the backup server and the vault have the same copies, the vault is closed, and the clean room is empty. `stage.sh after` does the same.
set -euo pipefail
export IN=SP-056
B=$LAB_HOME/sp-056/data/backup
does() { "$ROOT/lab" as "$1" vault "${@:2}" </dev/null 2>&1; }
if [ -d "$B/snapshots-away" ]; then find "$B/snapshots-away" -type f -exec mv -t "$B/repository/snapshots" {} +; fi
must() { local want=$1 got; shift; got=$(does "$@") && grep -qF "$want" <<<"$got" || { echo "vault ${*:2}, as $1: ${got:0:200}" >&2; exit 1; }; }
does sol close >/dev/null || true
if ! grep -qF '"parts given": 0' <<<"$(does nia state)"; then   # one keeper alone gave a part of the key. The vault forgets it when it opens and closes
  does nia open >/dev/null || true; does sol open >/dev/null || true; does sol close >/dev/null || true
  sleep 2   # the vault's program looks once a second
  must '"parts given": 0' nia state
fi
does mei clear >/dev/null || true
must '' mei backup
must '' nia pull
must '"arrived"' nia points
