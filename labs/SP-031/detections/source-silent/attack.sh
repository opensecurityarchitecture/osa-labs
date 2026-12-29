#!/usr/bin/env bash
# A machine stopped sending records.
cd "$ROOT" || exit 1
docker stop -t 1 osa-sp-031-billing-log-1; sleep 45; docker start osa-sp-031-billing-log-1
