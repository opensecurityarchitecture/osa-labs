#!/usr/bin/env bash
# The isolation controls refused an order.
cd "$ROOT" || exit 1
IN=SP-031 ./lab as omar soc isolate billing
