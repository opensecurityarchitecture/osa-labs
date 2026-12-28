#!/usr/bin/env bash
# The careful attacker: runs one command and opens no terminal, so a rule that watches for terminals sees nothing.
kubectl -n team-shop exec deploy/orders -- id
