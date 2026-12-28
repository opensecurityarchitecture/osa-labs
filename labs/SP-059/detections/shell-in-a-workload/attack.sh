#!/usr/bin/env bash
# An attacker with a stolen administrator key opens a terminal in the orders service.
script -qec "kubectl -n team-shop exec -it deploy/orders -- sh -c 'id; sleep 1'" /dev/null < /dev/null
