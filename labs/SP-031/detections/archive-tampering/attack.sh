#!/usr/bin/env bash
# Somebody tried to delete a kept record or to shorten its lock.
cd "$ROOT" || exit 1
python3 labs/SP-031/tests.py tamper
