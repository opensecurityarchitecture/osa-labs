#!/usr/local/bin/python
"""
The command `vault`, on the desks of the recovery team. Each person sees the part that is theirs.

  mei     vault backup                    make a full backup of production now
          vault catalogue                 what the last backup holds, how old each part is, and what nobody copies
          vault build SERVICE             build sign-in, leave or expenses in the clean room, from the code in the copies
          vault clear                     end a drill: close the clean room and empty it
  nia,    vault state                     what the vault holds, and whether it's open
  sol     vault points                    the times that the vault can go back to
          vault pull                      fetch the new files from the backup server now
          vault open                      give your part of the key. It takes two keepers
          vault send [TIME]               send the clean room the copies up to a time, such as 2027-01-31T12:00:00Z
          vault close                     close the vault again
  paul    vault passed SERVICE "WHAT"     a user opened my service in the clean room, and its data is right
          vault release SERVICE           let people back to this service. Grace has to say so too
  all     vault room                      where the rebuild stands
          vault report                    the time each service took and the work it lost, beside the targets
          vault records                   who opened what, after which restore
          vault alerts                    the alerts on your phone
          vault alerts --wait "WORDS" [SECONDS] [SINCE]    wait for a new one with those words, and fail without one
"""

import json
import os
import sys
import time
from pathlib import Path

from common import No
from recovery import call

WHO = os.environ["WHO"]
BACKUP, VAULT, ROOM, KEYS = "https://backup-server.osa.test:8443", "https://backup-vault.osa.test:8443", "https://rebuild.osa.test:8443", "https://vault-keys.osa.test:8200/v1"


def show(got):
    print(json.dumps(got, indent=1))
    return 0


def catalogue():
    import time
    got = call(f"{BACKUP}/catalogue")
    now = time.time()
    rows = {n: {"kind": a["kind"], "files": len(a["files"]), "taken": a["taken"], "minutes old": round((now - (time.mktime(time.strptime(a["taken"], "%Y-%m-%dT%H:%M:%SZ")) - time.timezone)) / 60, 1), "rpo_minutes": a["rpo_minutes"]} for n, a in got["services"].items()}
    return show({"made": got["made"], "missed": got["missed"], "services": rows, "late": sorted(n for n, r in rows.items() if r["minutes old"] > r["rpo_minutes"]), **call(f"{BACKUP}/list", timeout=60)})


def open_():
    """The part never leaves this desk but for the vault's key service."""
    now = call(f"{KEYS}/sys/unseal", "PUT", {"key": Path("/part/part").read_text().strip()})
    if now["sealed"]:
        return show({"open": False, "parts given": now["progress"], "parts needed": now["t"]})
    return show({"open": True})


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
    file = Path("/phone/alerts.jsonl")
    if option == "--wait":
        return show(wait_for(lambda: [json.loads(line) for line in file.read_text().splitlines()[-25:]] if file.exists() else [], *words))
    for line in file.read_text().splitlines()[-25:] if file.exists() else ["no alerts"]:
        print(line)
    return 0


def main(what="help", *rest):
    calls = {
        "backup": lambda: show(call(f"{BACKUP}/now", "POST", {}, timeout=300)), "catalogue": catalogue,
        "state": lambda: show(call(f"{VAULT}/state")), "points": lambda: show(call(f"{VAULT}/points")), "pull": lambda: show(call(f"{VAULT}/pull", "POST", {}, timeout=300)),
        "open": open_, "send": lambda: show(call(f"{VAULT}/send", "POST", {"until": rest[0]} if rest else {}, timeout=300)), "close": lambda: show(call(f"{VAULT}/close", "POST", {})),
        "build": lambda: show(call(f"{ROOM}/build/{rest[0]}", "POST", {}, timeout=400)), "passed": lambda: show(call(f"{ROOM}/passed/{rest[0]}", "POST", {"what": " ".join(rest[1:])})),
        "release": lambda: show(call(f"{ROOM}/release/{rest[0]}", "POST", {})), "room": lambda: show(call(f"{ROOM}/state")), "report": lambda: show(call(f"{ROOM}/report")),
        "clear": lambda: show(call(f"{ROOM}/clear", "POST", {}, timeout=60)), "records": lambda: show(call(f"{ROOM}/records")), "alerts": lambda: alerts(*rest)}
    if what not in calls:
        print(__doc__.strip())
        return 0 if what in ("help", "--help", "-h") else 2
    try:
        return calls[what]()
    except No as no:
        print("refused:", no.why)
    except FileNotFoundError:
        print("refused: you hold no part of the vault's key")
    except OSError as error:
        print("refused: the network has no way from this desk to that service" if "timed out" in str(error) or "unreachable" in str(error) else f"refused: {error}")
    except IndexError:
        print("something is missing. See: vault help")
    return 1


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
