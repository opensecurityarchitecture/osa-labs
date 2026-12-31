#!/usr/bin/env bash
# Each lab alone on a fresh start: up, up again, its checks, its guide. memory.json gets what was in use with nobody at work, and the most.
#   base/alone.sh SP-057 SP-040        takes down whatever is up first
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
[ $# -gt 0 ] || { sed -n 2,3p "$0"; exit 2; }
LOG=${LAB_HOME:-$HOME/.osa-labs}/alone; mkdir -p "$LOG"; BAD=0
inuse() { awk '/^MemTotal/ {t=$2} /^MemAvailable/ {a=$2} END {print int((t-a)/1024)}' /proc/meminfo; }
# Ubuntu's own daily update takes about 0.7 GB for ten minutes, so a lab that is measured during one looks too big
updating() { systemctl is-active apt-daily.service apt-daily-upgrade.service 2>/dev/null | grep '^activ' >/dev/null; }
step() { local name=$1; shift; "$@" </dev/null >"$LOG/$LAB-$name.log" 2>&1 || { BAD=1; echo "$LAB: $name failed, see $LOG/$LAB-$name.log"; broken >> "$LOG/$LAB-$name.log"; }; }
# What a program that won't stay up says itself. `lab down` takes that away
broken() { for c in $(docker ps -aq --filter status=restarting --filter status=exited); do docker inspect -f '== {{.Name}} {{.State.Status}}, exit {{.State.ExitCode}}, started {{.RestartCount}} times more' "$c"; docker logs --tail 8 "$c" 2>&1; done; }
./lab down </dev/null >/dev/null 2>&1; mkdir -p "$LOG"; sleep 5; python3 base/guide.py memory empty "$(inuse)" >/dev/null
for LAB in "$@"; do
  while updating; do sleep 10; done
  ./lab down </dev/null >/dev/null 2>&1; mkdir -p "$LOG"; : > "$LOG/$LAB.memory"; touch "$LOG/$LAB.start"
  while :; do inuse >> "$LOG/$LAB.memory"; sleep 2; done & WATCH=$!
  step up ./lab up "$LAB"; step again ./lab up "$LAB"; sleep 20; REST=$(inuse)
  step test ./lab test "$LAB"; step guide ./lab guide --check
  kill "$WATCH"; wait "$WATCH" 2>/dev/null; MOST=$(sort -n "$LOG/$LAB.memory" | tail -1)
  if updating || [ -n "$(find /var/lib/apt/periodic/upgrade-stamp -newer "$LOG/$LAB.start" 2>/dev/null)" ]; then echo "$LAB: Ubuntu updated itself meanwhile, so its memory isn't recorded. Run it again"
  else python3 base/guide.py memory "$LAB" "$REST" "$MOST" >/dev/null; fi
  echo "$LAB: $(grep -h 'checks pass' "$LOG/$LAB-test.log" | tail -1 | cut -d. -f1). $REST MB at rest, $MOST MB at most"
done
exit "$BAD"
