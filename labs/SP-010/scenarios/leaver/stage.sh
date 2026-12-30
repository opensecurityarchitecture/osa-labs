#!/usr/bin/env bash
# Sets the stage for a round: every application is on the network, and Zoe works here, with an account and an open session in the expenses system.
# `stage.sh after` leaves the lab whole. Zoe has left by then.
set -euo pipefail
export IN=SP-010
as() { "$ROOT/lab" as "$@" </dev/null 2>&1; }
says() { local want=$1 got; shift; got=$(as "$@") || true; grep -qE "$want" <<<"$got"; }   # a refusal is an answer as well
soon() { local n=$1; shift; for _ in $(seq "$n"); do ! "$@" || return 0; sleep 1; done; echo "this never came true: $*" >&2; return 1; }
"$ROOT/lab" cut expenses.osa.test --mend >/dev/null
[ "${1:-before}" = before ] || exit 0
for p in hana paul noor idris ana; do as "$p" office enrol >/dev/null || true; done   # somebody who has keys keeps them
if says '"closed": null' noor office register zoe; then as hana office end zoe >/dev/null || true; fi   # from an exercise, or a round that somebody left
soon 40 says '"closed": "2|no record' noor office register zoe
as hana office hire zoe Accountant paul >/dev/null
arrived() { as zoe office enrol >/dev/null || true; says '"you": "zoe"' zoe office open expenses; }
soon 40 arrived
