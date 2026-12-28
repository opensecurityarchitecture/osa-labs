#!/usr/bin/env bash
# An administrator, or somebody with their key, changes a running service and leaves Git out.
kubectl -n team-shop annotate deployment orders "osa-labs/touched=$(date +%s)" --overwrite
kubectl -n team-shop annotate deployment orders osa-labs/touched-
