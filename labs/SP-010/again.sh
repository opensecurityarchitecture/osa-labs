#!/usr/bin/env bash
# again.sh partner|administrators    one part of this lab's setup in the sign-in service, once more. The stages call it.
# The whole setup would also undo what the labs on top of this one have changed there.
set -euo pipefail
L=$LAB_HOME/sp-010 HERE=$ROOT/labs/SP-010
exec docker run --rm --network osa-admin -e SIGN_IN=https://login.osa.test:8444 -u "$LAB_UID:$LAB_GID" -v "$LAB_HOME/network/hosts:/etc/hosts:ro" -v "$L/lab:/lab:ro" -v "$LAB_HOME/sign-in/setup:/setup:ro" -v "$L/keys:/keys:ro" \
  -v "$ROOT/services/sign-in:/sign-in:ro" -v "$HERE/setup.py:/realm.py:ro" -v "$HERE/company.json:/company.json:ro" -v "$L/state/people:/people:ro" osa-people:lab \
  python -B -c 'import sys; sys.path.insert(0, "/"); import realm; getattr(realm, sys.argv[1])()' "$1"
