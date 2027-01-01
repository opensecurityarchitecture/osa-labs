#!/usr/local/bin/python
"""
The command `access`, on the desk of everybody in this lab.

  access ask server-1 4711 [hours]     ask for one system, with an open ticket (1 hour if you don't say)
  access list                          the requests, who approved them and how they stand
  access approve last                  approve a request for a system you answer for. A number works too
  access ssh server-1 [command]        open a session through the broker. It is recorded
  access invite tom server-1 4712      let a supplier's engineer in, for one case
  access owner server-1 ravi           ask for one more approver. Two owners of tier 0 have to agree
  access end mei                       security operations: close every session of an account, and lock it
  access unlock mei                    the security architect: open a locked account again
  access alerts                        security operations: the last alerts of the request service
  access alerts --wait "WORDS" [SECONDS] [SINCE]    wait for a new alert with those words, and fail without one
  access recordings                    the last recordings
  access watch NAME 17                 security operations: play a recording, with the number of a case
  access visit [command]               a supplier's engineer: the session that an employee opened for you
  access emergency server-1 [command]  from the safe: straight to a system, when the broker is down. It raises an alert
"""

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from calls import ACCESS, RECORDINGS, ask, new_key
from common import No, stamp

SSH = ["ssh", "-o", "IdentitiesOnly=yes", "-o", "UserKnownHostsFile=/lab/known_hosts", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=5"]


def number(which):
    if which != "last":
        return int(which)
    waiting = [r["id"] for r in ask(ACCESS + "list", {})["requests"] if r["status"] == "waiting"]
    return waiting[-1] if waiting else sys.exit("nothing waits for an approval")


def connect(key, whom, command):
    return subprocess.call([*SSH, *(["-tt", "-o", "LogLevel=INFO"] if os.isatty(0) else ["-q"]), "-i", key, whom, *command])


def ssh(system, *command):
    """The key is made here for this one session. The certificate for it opens the broker, and no system."""
    with tempfile.TemporaryDirectory() as folder:
        got = ask(ACCESS + "enter", {"system": system, "public_key": new_key(folder)})
        Path(folder, "key-cert.pub").write_text(got["certificate"] + "\n")
        return connect(f"{folder}/key", "open@broker.osa.test", command)


def with_key(source, whom, command, certificate=None):
    """The key comes from a folder that this program can only read, and SSH wants it readable by nobody else."""
    with tempfile.TemporaryDirectory() as folder:
        for name, text in (("key", Path(source).read_text()), ("key-cert.pub", certificate)):
            if text:
                file = Path(folder, name)
                file.touch(0o600)
                file.write_text(text)
        return connect(f"{folder}/key", whom, command)


def wait_for(read, words, seconds="120", since=""):
    """The first alert with those words from that time on, or else from now on."""
    since, until = since or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), time.time() + int(seconds)
    while time.time() < until:
        for found in read():
            if found.get("queued", found["time"]) >= since and words.lower() in json.dumps(found, ensure_ascii=False).lower():
                return found
        time.sleep(1)
    sys.exit(f"no alert with those words in {seconds} seconds")


def alerts(option=None, *words):
    file = Path("/alerts/alerts.jsonl")
    if not file.parent.exists():
        sys.exit("refused: security operations read the alerts")
    read = lambda: [json.loads(line) for line in file.read_text().splitlines()[-30:]] if file.exists() else []   # noqa: E731
    for found in [wait_for(read, *words)] if option == "--wait" else read():
        print(json.dumps(found))


def show_list():
    got = ask(ACCESS + "list", {})
    for r in got["requests"]:
        until = f", until {stamp(r['until'])}" if r["status"] == "open" else ""
        what = f"makes {r['new_owner']} an approver of {r['system']}" if r.get("new_owner") else f"{r['system']} (tier {r['tier']}), ticket {r['ticket']}"
        print(f"{r['id']:>4}  {r['status']}{until}  {r['who']}: {what}" + (f", approved by {' and '.join(r['approvals'])}" if r["approvals"] else ""))
    for who, why in got["locked"].items():
        print(f"      {who} is locked: {why}")


def watch(name, case):
    for line in ask(RECORDINGS + "watch", {"name": name, "case": case})["lines"]:
        piece = json.loads(line)
        if isinstance(piece, dict):
            print(f"{piece['title']}, request {piece['request']}, ticket {piece['ticket']}, approved by {' and '.join(piece['approved_by'])}\n{piece['command']}")
        else:
            print(piece[2] if piece[1] == "o" else f"[{piece[2]}]" if piece[1] == "x" else "", end="")
    print()


def main(what, *rest):
    if what == "ask":
        got = ask(ACCESS + "request", {"system": rest[0], "ticket": rest[1], "hours": rest[2] if rest[2:] else 1})
        need = {0: "It is open", 1: "It waits for one approval, from ", 2: "It waits for two approvals, from "}[got["needs"]]
        print(f"request {got['request']}. {need}" + (" or ".join(got["owners"]) if got["needs"] == 1 else " and ".join(got["owners"]) if got["needs"] else ""))
    elif what == "list":
        show_list()
    elif what == "approve":
        got = ask(ACCESS + "approve", {"request": number(rest[0])})
        print(f"request {got['request']}: " + ({"open": "access is open", "done": "done"}.get(got["status"]) or f"{got['missing']} more approval needed"))
    elif what == "ssh":
        return ssh(*rest)
    elif what == "invite":
        got = ask(ACCESS + "invite", {"who": rest[0], "system": rest[1], "ticket": rest[2], "hours": rest[3] if rest[3:] else 1})
        print(f"request {got['request']}: {rest[0]} may open a session on {rest[1]}")
    elif what == "owner":
        got = ask(ACCESS + "owner", {"system": rest[0], "who": rest[1]})
        print(f"request {got['request']} waits for two approvals")
    elif what in ("end", "unlock"):
        ask(ACCESS + what, {"who": rest[0]})
        print(f"{rest[0]} is {'locked, and every session is closing' if what == 'end' else 'open again'}")
    elif what == "alerts":
        alerts(*rest)
    elif what == "recordings":
        print("\n".join(ask(RECORDINGS + "recordings", {})["recordings"]) or "nothing yet")
    elif what == "watch":
        watch(*rest)
    elif what == "visit":
        return with_key("/me/key", "open@broker.osa.test", rest)
    elif what == "emergency":
        return with_key("/safe/key", f"emergency@{rest[0]}.osa.test", rest[1:], Path("/safe/key-cert.pub").read_text())
    else:
        print(__doc__.strip())
        return 0 if what == "help" else 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(*(sys.argv[1:] or ["help"])))
    except No as error:
        sys.exit(f"refused: {error.why}")
    except (IndexError, TypeError, ValueError):
        sys.exit(__doc__.strip())
    except OSError as error:
        sys.exit(f"no answer: {error}")
