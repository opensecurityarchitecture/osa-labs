#!/usr/bin/env bash
# Sets the stage for a round: the sign-in service has the partner that was agreed, and no other. `stage.sh after` does the same.
set -euo pipefail
export IN=SP-010
"$ROOT/lab" as idris office enrol </dev/null >/dev/null 2>&1 || true   # somebody who has keys keeps them
"$ROOT/lab" as idris office distrust fast-books </dev/null >/dev/null 2>&1 || true
got=$("$ROOT/lab" as idris office admin /identity-provider/instances </dev/null 2>&1)
grep -qF '"alias": "partner"' <<<"$got" && ! grep -qF 'fast-books' <<<"$got"
