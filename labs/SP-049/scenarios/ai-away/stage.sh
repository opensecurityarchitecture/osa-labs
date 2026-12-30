#!/usr/bin/env bash
# Sets the stage for a round: the AI runs, and it's switched on. `stage.sh after` does the same.
set -euo pipefail
export IN=SP-049
docker start osa-sp-049-ai-service-1 >/dev/null
on() { local got; got=$("$ROOT/lab" as grace ai start </dev/null 2>&1) && grep -qF '"on": true' <<<"$got" && got=$("$ROOT/lab" as grace ai state </dev/null 2>&1) && grep -qF '"version"' <<<"$got"; }
for _ in $(seq 20); do ! on || exit 0; sleep 2; done
echo "the AI doesn't come back" >&2; exit 1
