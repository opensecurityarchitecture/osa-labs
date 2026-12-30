#!/usr/bin/env bash
# OSA's welcome at this machine's own sign-in: a notice before it over SSH, and the logo after it. "off" takes both away.
set -uo pipefail
NOTICE=/etc/osa-labs-notice MOTD=/etc/motd SSHD=/etc/ssh/sshd_config.d/10-osa-labs.conf
ours() { grep -q "Open Security Architecture" "$1" 2>/dev/null; }
again() { sudo systemctl try-reload-or-restart ssh >/dev/null 2>&1; }
if [ "${1:-}" = off ]; then
  sudo rm -f "$SSHD" "$NOTICE"; ! ours "$MOTD" || sudo rm -f "$MOTD"; again; echo "this machine greets people as it did before"; exit 0
fi
# Plain text, written once. Nothing from this folder runs when somebody signs in
if [ -s "$MOTD" ] && ! ours "$MOTD"; then echo "$MOTD has a text of its own, and stays"
else { PYTHONIOENCODING=utf-8 FORCE_COLOR=1 python3 -B "$ROOT/base/banner.py" 2>&1; echo "  Start with: cd ${ROOT/#$HOME/\~} && ./lab status"; echo; } | sudo tee "$MOTD" >/dev/null; fi
if [ -d "${SSHD%/*}" ] && command -v sshd >/dev/null; then
  sudo tee "$NOTICE" >/dev/null <<'N'

  Open Security Architecture, Pattern Labs
  https://www.opensecurityarchitecture.org

  This machine runs security labs, with attacks in them. Sign in only if
  whoever runs it has given you access. Each sign-in is logged.

N
  echo "Banner $NOTICE" | sudo tee "$SSHD" >/dev/null
  if sudo sshd -t; then again; else sudo rm -f "$SSHD"; echo "SSH refused the notice, so it's out again"; exit 1; fi
fi
echo "this machine's sign-in shows OSA's welcome. ./lab welcome off takes it away"
