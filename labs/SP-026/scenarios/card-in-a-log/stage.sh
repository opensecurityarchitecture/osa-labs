#!/usr/bin/env bash
# Sets the stage for a round: the payment program has no refused records in its file. `stage.sh after` does the same.
set -euo pipefail
rm -f "$LAB_HOME/sp-026/state/unsent.jsonl"
docker exec osa-sp-026-card-payments-1 true
