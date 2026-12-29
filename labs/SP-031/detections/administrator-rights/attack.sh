#!/usr/bin/env bash
# Somebody added an account to the administrators of a machine.
cd "$ROOT" || exit 1
IN=SP-031 ./lab as mei ssh billing.osa.test doas usermod -aG wheel nobody
IN=SP-031 ./lab as mei ssh billing.osa.test doas gpasswd -d nobody wheel
