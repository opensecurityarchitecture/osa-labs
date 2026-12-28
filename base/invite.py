#!/usr/bin/env python3
"""
Lets somebody else sit down at one desk of the lab, with the SSH key they already have. You get their public key, and they keep the private one.

    ./lab invite ana "ssh-ed25519 AAAA... sam"   this key opens Ana's desk. Or: ./lab invite ana < sam.pub
    ./lab invite                                 who is invited, and to which desk
    ./lab invite --end sam                       take an invitation back. --end all takes them all

They sign in with: ssh osa@your-vm, or run one command: ssh osa@your-vm office help. With several labs up they name one: ssh -t osa@your-vm SP-058
The key opens that desk alone: no shell on this machine, no files, no tunnels. ./lab down ends every invitation.
Every sign-in is written down with the player's name, in evidence/players.jsonl. Several people may share a desk, each with a key and a name of their own.
"""

import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FILE, MARK = Path.home() / ".ssh/authorized_keys", "osa-lab:"


def lines():
    return FILE.read_text().splitlines() if FILE.exists() else []


def invitations():
    return [line.rsplit(MARK, 1)[1].split(":", 1) for line in lines() if f" {MARK}" in line]


def write(kept):
    """Only our own lines change. The file is replaced in one step, so a sign-in never meets half of it."""
    FILE.parent.mkdir(mode=0o700, exist_ok=True)
    new = FILE.with_name("authorized_keys.osa-lab")
    new.write_text("".join(line + "\n" for line in kept))
    new.chmod(0o600)
    new.replace(FILE)


def end(who):
    kept = [x for x in lines() if f" {MARK}" not in x or (who != "all" and x.rsplit(":", 1)[1] != who)]
    gone = len(lines()) - len(kept)
    if gone:
        write(kept)
    # The stop button: whatever that player still has open goes too
    ours = "label=osa.lab/player" + ("" if who == "all" else f"={who}")
    still = subprocess.run(["docker", "ps", "-q", "--filter", ours], capture_output=True, text=True).stdout.split()
    if still:
        subprocess.run(["docker", "rm", "-f", *still], capture_output=True)
    print(f"{gone} invitation{'s' * (gone != 1)} ended, and {len(still)} open desk{'s' * (len(still) != 1)} closed")


def invite(desk, key):
    if desk not in json.loads((ROOT / "people.json").read_text()):
        sys.exit(f"there is no {desk} in the lab. ./lab guide lists the people")
    # The type, the key and a name. Anything before the type would be an option, and those are ours to set
    parts = re.fullmatch(r"((?:sk-)?(?:ssh-ed25519|ecdsa-sha2-nistp(?:256|384|521))(?:@openssh\.com)?) ([A-Za-z0-9+/=]+)(?: (.*))?", key.strip())
    if not parts or subprocess.run(["ssh-keygen", "-l", "-f", "-"], input=f"{parts[1]} {parts[2]}\n", text=True, capture_output=True).returncode:
        sys.exit("that isn't a public key that we take. Ed25519 and ECDSA keys work, also on a security key: ssh-keygen -t ed25519")
    if any(f" {parts[2]} " in line + " " for line in lines()):
        sys.exit("this key opens something here already. A person who wants a second desk brings a second key")
    name = re.sub(r"[^a-z0-9.-]", "-", (parts[3] or "guest").lower())[:40]
    taken = {n for _, n in invitations()}
    name = next(n for n in [name] + [f"{name}-{i}" for i in range(2, 99)] if n not in taken)
    write(lines() + [f'restrict,pty,command="{ROOT}/lab guest {desk} {name}" {parts[1]} {parts[2]} {MARK}{desk}:{name}'])
    print(f"{name} has {desk}'s desk: ssh {os.environ.get('USER', 'osa')}@this-machine\nTake it back with: ./lab invite --end {name}")


def main(first=None, *rest):
    if not first:
        for desk, name in invitations():
            print(f"{name:<24} {desk}")
        print(f"{len(invitations())} invited")
    elif first == "--end" and rest:
        end(rest[0])
    elif first == "--note":
        with open(Path(os.environ["LAB_HOME"]) / "evidence/players.jsonl", "a") as log:
            log.write(json.dumps({"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "player": rest[0], "desk": rest[1], "started": rest[2] or "a shell"}) + "\n")
    elif first.startswith("-"):
        print(__doc__.strip())
    else:
        invite(first, " ".join(rest) or sys.stdin.readline())


main(*sys.argv[1:])
