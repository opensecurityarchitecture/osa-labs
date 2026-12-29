#!/usr/bin/env bash
# Somebody tried to open the monitoring platform with an account of the company.
cd "$ROOT" || exit 1
IN=SP-031 ./lab as mei soc --company alerts
