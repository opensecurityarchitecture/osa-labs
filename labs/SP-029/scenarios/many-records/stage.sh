#!/usr/bin/env bash
# Sets the stage: Ana may read the plans, and the first lease says whether the copying was agreed. `stage.sh after` clears it again.
# STORY is the back story from stories.json.
set -euo pipefail
export IN=SP-029
at() { "$ROOT/lab" as "$@" < /dev/null; }
for who in ana hana noor ines; do at "$who" sh -c 'office enrol > /dev/null 2>&1; work report > /dev/null'; done
if ! at noor work policy | grep '^plans ' | grep -qE 'read: (.*, )?ana(,| )'; then
  at ines work propose ana-again "The question about the leases is settled" > /dev/null
  at noor work approve last > /dev/null
fi
for _ in $(seq 40); do open=$(at ana work open plans 2>&1 || true); grep -q 'Lease of the shop' <<<"$open" && break; sleep 2; done
grep -q 'Lease of the shop' <<<"$open"
said="Nothing to note"
if [ "$1 ${STORY:-}" = "before agreed" ]; then said="Agreed with Ines: Ana takes all the leases to the lawyer this week"; fi
at noor work change plans/11 "$said" > /dev/null
