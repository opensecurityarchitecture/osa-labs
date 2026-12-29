#!/usr/bin/env bash
# Somebody tried to change a detection rule in the console.
cd "$ROOT" || exit 1
IN=SP-031 ./lab as omar soc rule edit password-file
