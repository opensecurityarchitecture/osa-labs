#!/usr/bin/env bash
# Sets the stage for a round: Lea is a customer of the shop and signed in. `stage.sh after` does the same.
set -euo pipefail
export IN=SP-008
touch "$LAB_HOME/sp-008/round-begins"
desk() { "$ROOT/lab" as "$@" </dev/null 2>&1; }
for _ in $(seq 5); do ! desk lea visit orders | grep -F '200' >/dev/null || exit 0; desk lea visit in >/dev/null || true; ! desk lea visit orders | grep -F '200' >/dev/null || exit 0; desk lea visit join "lea$RANDOM" >/dev/null || true; done
echo "Lea can't sign in to the shop" >&2; exit 1
