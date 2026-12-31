#!/usr/bin/env bash
# Sets the stage for a round: the sign-in service has the partner that was agreed, and not the one of the last round. `stage.sh after` does the same.
set -euo pipefail
export IN=SP-010
idris() { "$ROOT/lab" as idris office "$@" </dev/null 2>&1; }
partners() { got=$(idris admin /identity-provider/instances) || { echo "Idris can't read the partners: ${got:0:200}" >&2; exit 1; }; }
bash "$ROOT/labs/SP-010/at-work.sh" idris
idris distrust fast-books >/dev/null || true
partners
if ! grep -qF '"alias": "partner"' <<<"$got"; then   # somebody took the wrong one away. The setup makes it again, and Vera comes in as somebody new
  got=$(bash "$ROOT/labs/SP-010/again.sh" partner 2>&1) || { echo "the setup can't make the partner again: $(tail -c 200 <<<"$got")" >&2; exit 1; }
  vera=$(idris admin '/users?exact=true&username=vera' | sed -n 's/^ *"id": "\([0-9a-f-]*\)".*/\1/p' | head -1)
  [ -z "$vera" ] || idris admin "/users/$vera" DELETE >/dev/null
  partners
fi
grep -qF '"alias": "partner"' <<<"$got" || { echo "the partner that was agreed is missing" >&2; exit 1; }
! grep -qF 'fast-books' <<<"$got" || { echo "the partner of the last round is still there" >&2; exit 1; }
