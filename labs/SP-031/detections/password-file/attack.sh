#!/usr/bin/env bash
# Somebody read /etc/shadow, which holds the password hashes of a machine.
cd "$ROOT" || exit 1
IN=SP-031 ./lab as ana ssh laptop-2.osa.test doas cat /etc/shadow
