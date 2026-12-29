#!/usr/bin/env bash
# Opens Kit's workstation: a shell, or one command. It reaches what the lab network opens to the outside, and nothing else: no internet and not this machine.
#   kali.sh [command]          a shell, or one command
#   kali.sh --at ZONE [...]    the same from inside: users, dmz, apps and so on. Kit has a machine there that nobody knows, and gets no rights with it
#   kali.sh --desktop [off]    a desktop with a browser. Its screen is a file on this machine, and you reach it through your own SSH connection
set -euo pipefail
export AT=outside; [ "${1:-}" != --at ] || { AT=${2:?Say which zone}; shift 2; }
[ "$AT" = outside ] || docker network inspect "osa-$AT" >/dev/null 2>&1 || { echo "No zone called $AT is up. These are: $(docker network ls --filter label=osa.lab/zone --format '{{.Name}}' | sed 's/^osa-//' | sort | paste -sd' ')" >&2; exit 1; }
[ "$AT" != outside ] || docker network inspect osa-outside >/dev/null 2>&1 || { echo "None of the labs that are up can be reached from outside yet. Try: ./lab up SP-059" >&2; exit 1; }
made() { docker image inspect "$1" >/dev/null 2>&1 || echo "$2" >&2; docker build -q -t "$1" "${@:3}" >/dev/null 2>&1 || { echo "it couldn't be made. See why with: docker build ${*: -1}" >&2; exit 1; }; }   # quick when nothing changed
made osa-kali:lab "making the workstation, about 200 MB the first time" "$ROOT/base/kali"
mkdir -p "$LAB_HOME/kali"
read -ra BOX <<<"${DESK_OPTIONS:---hostname $AT}"
BOX+=(--network "osa-$AT" -u "$LAB_UID:$LAB_GID" -e HOME=/home/kit --cap-drop ALL --security-opt no-new-privileges:true
  -v "$LAB_HOME/network/hosts:/etc/hosts:ro" -v "$LAB_HOME/kali:/home/kit" -w /home/kit)
if [ "${1:-}" = --desktop ]; then
  docker rm -f osa-kali-desktop >/dev/null 2>&1 || true
  [ "${2:-}" != off ] || { rm -rf "$LAB_HOME/kali/.screen"; echo "the desktop is off"; exit 0; }
  made osa-kali-desktop:lab "adding the desktop, about 175 MB the first time" --build-arg "OWNER=$LAB_UID" "$ROOT/base/kali/desktop"
  WORD=$(openssl rand -hex 4); rm -rf "$LAB_HOME/kali/.screen"; (umask 077; mkdir "$LAB_HOME/kali/.screen"; echo "$WORD" > "$LAB_HOME/kali/.screen/word"
    PYTHONIOENCODING=utf-8 FORCE_COLOR=1 python3 "$ROOT/base/banner.py" '' kit 2> "$LAB_HOME/kali/.screen/banner")
  docker run -d --name osa-kali-desktop "${BOX[@]}" --shm-size 512m osa-kali-desktop:lab >/dev/null
  for _ in $(seq 60); do [ -S "$LAB_HOME/kali/.screen/vnc" ] && break; sleep 0.5; done
  [ -S "$LAB_HOME/kali/.screen/vnc" ] || { echo "the desktop didn't start:" >&2; docker logs --tail 5 osa-kali-desktop >&2; exit 1; }
  python3 "$ROOT/base/banner.py" '' kit
  cat <<U
Kit's desktop is on. On your own computer:

  ssh -N -L 5901:$LAB_HOME/kali/.screen/vnc $(id -un)@$(hostname)

Then open vnc://localhost:5901 in a VNC viewer, which on a Mac is Finder's Connect to Server. The password is $WORD
To end it: ./lab kali --desktop off
U
  exit 0
fi
T=(); [ ! -t 0 ] || T=(-t)
[ $# -gt 0 ] || { python3 "$ROOT/base/banner.py" '' kit; set -- bash --norc; }
exec docker run --rm -i --init "${T[@]}" --name "osa-kali-$$" "${BOX[@]}" osa-kali:lab "$@"
