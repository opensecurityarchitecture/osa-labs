#!/usr/bin/env bash
# Sets the stage for a round: the shop runs, the breached pod of the last round is gone, and Kit has stolen a key that works.
set -euo pipefail
kubectl -n team-shop delete pod -l osa.lab/quarantine=true --ignore-not-found --grace-period=1 --timeout=60s >/dev/null
kubectl -n team-shop wait --for=create serviceaccount/orders --timeout=240s >/dev/null
# A pod that started before its account was made again never gets ready. So a second try starts a new one.
kubectl -n team-shop rollout status deploy/orders --timeout=40s >/dev/null 2>&1 || {
  kubectl -n team-shop delete pod -l app=orders --grace-period=5 >/dev/null
  kubectl -n team-shop rollout status deploy/orders --timeout=90s >/dev/null
}
python3 "$ROOT/base/guide.py" stolen SP-059
