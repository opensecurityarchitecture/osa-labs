#!/usr/bin/env bash
# Sets the stage for a round: the policy asks for two signatures, release 9.0 is installed, and there is no 9.1. `stage.sh after` puts back the policy and the release from before.
set -euo pipefail
export IN=SP-040; D=$LAB_HOME/sp-040/data P=$LAB_HOME/sp-040/conf/policy.json
desk() { "$ROOT/lab" as "$@" </dev/null 2>&1; }
rm -rf "$D/releases/9.1"
if [ "${1:-}" = after ]; then rm -rf "$D/releases/9.0"; if [ -f "$D/installed.before" ]; then mv "$D/installed.before" "$D/installed"; else rm -f "$D/installed"; fi
  if [ -f "$D/policy.before" ]; then was=$(cat "$D/policy.before"); desk mei crypto apply "$was" >/dev/null; rm -f "$D/policy.before"; fi; exit 0
fi
[ ! -f "$D/installed" ] || [ -f "$D/installed.before" ] || cp "$D/installed" "$D/installed.before"; rm -f "$D/installed"
if ! grep -F '"name": "after"' "$P" >/dev/null; then echo before > "$D/policy.before"; desk mei crypto apply after >/dev/null; fi   # a fresh lab stands before the move
desk ana crypto sign 9.0 | grep -F 'ML-DSA' >/dev/null || { echo "the policy doesn't ask for a post-quantum signature" >&2; exit 1; }
got=$(desk ana crypto install 9.0) && grep -qx '9.0' "$D/installed" || { echo "release 9.0 isn't installed: ${got:0:200}" >&2; exit 1; }
