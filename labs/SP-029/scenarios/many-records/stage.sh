#!/usr/bin/env bash
# Sets the stage: Ana may read the plans, and the first lease says whether the copying was agreed. `stage.sh after` clears it again.
# STORY is the back story from stories.json.
# Whoever played the defender may have marked a computer as infected or lost, shut out an account, ended a contract, replaced a passkey or changed the lists. All of it goes back.
set -euo pipefail
export IN=SP-029
at() { "$ROOT/lab" as "$@" < /dev/null 2>&1; }
heard() { local got; for _ in $(seq 5); do ! got=$(at "$1" work report) || return 0; sleep 2; done; echo "the gateway takes no report from the computer of $1: $got" >&2; return 1; }
settled() { { at ines work propose "$1" "$2" && at noor work approve last; } > /dev/null || { echo "the change $1 didn't go in" >&2; exit 1; }; }
at omar sh -c 'for p in ana hana noor ines dora mei; do work risk $p low; work found $p; done' > /dev/null &   # before the reports, since nobody listens to a computer that counts as lost
IN=SP-032 "$ROOT/lab" as omar sh -c 'for p in ana hana noor ines dora mei; do sso allow $p; done' < /dev/null > /dev/null 2>&1 &
wait
bash "$ROOT/labs/SP-010/at-work.sh" ana hana noor ines
for who in ana hana noor ines; do heard "$who"; done
got=$(at noor work policy) || { echo "Noor can't read the access policy: ${got:0:200}" >&2; exit 1; }
readers=$(sed -n 's/^plans .* read: \(.*\) change: .*/ \1/p' <<<"$got")
if [[ $readers == *" dora"* ]]; then settled dora-leaves "Dora is done with the plans"; fi
if [[ $readers != *" ana"* ]]; then settled ana-again "The question about the leases is settled"; fi
for _ in $(seq 40); do open=$(at ana work open plans || true); grep -q 'Lease of the shop' <<<"$open" && break; sleep 2; done
grep -q 'Lease of the shop' <<<"$open" || { echo "Ana can't open the plans: ${open:0:200}" >&2; exit 1; }
at hana work open news | grep -F 'The new warehouse opens in May' > /dev/null || at hana work change news 'The new warehouse opens in May' > /dev/null || true   # ten later notices push it off the page
note="Nothing to note"
if [ "$1 ${STORY:-}" = "before agreed" ]; then note="Agreed with Ines: Ana takes all the leases to the lawyer this week"; fi
at noor work change plans/11 "$note" > /dev/null || { echo "Noor can't write to the first lease" >&2; exit 1; }
