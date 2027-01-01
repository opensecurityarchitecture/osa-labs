"""
The store of records, in the security zone. The programs send what they decide and do, and none of them can read or change what is here. Each line carries the hash of
the one before it, so a line that was taken out shows. It compares what the gateway opened with what the decision point allowed, and says when a source goes quiet.
"""

import hashlib
import json
import threading
import time
from pathlib import Path

from common import No, keep_fresh, note, serve, stamp

LOG, ALERTS = Path("/store/records.jsonl"), "/store/alerts.jsonl"
SOURCES = ("access-gateway", "decision-point", "device-health", "plans", "office-apps", "plans-data")
turn, heard, quiet, allowed, waiting, refused, taken = threading.Lock(), {}, set(), {}, [], {}, {}
MANY = 15   # records that one person reads within two minutes. Nobody's usual work here comes near it
WANTED = {"emergency": "somebody used the emergency way", "emergency refused": "somebody tried the emergency way and was refused", "policy refused": "a policy was refused at the decision point",
          "policy live": "the access policy changed", "sessions made longer": "sessions go on without the decision point", "grant refused": "an application was sent a grant that isn't good",
          "not reached": "a session couldn't be ended"}


def last_hash():
    if not LOG.exists():
        return "0" * 64
    with LOG.open("rb") as file:
        file.seek(max(0, LOG.stat().st_size - 20000))
        return hashlib.sha256(file.read().splitlines()[-1]).hexdigest()


chain = {"last": last_hash()}


def alert(what, **more):
    note(ALERTS, alert=what, case="omar", **more)


def look(by, one):
    """What each record means beside the others."""
    event = one.get("event")
    if by == "decision-point" and event == "decision":
        if one["decision"]:
            allowed[one["id"]] = (one["who"], one["app"], one["action"], one["device"])
            for old in list(allowed)[:-5000]:
                del allowed[old]
        else:
            now = time.time()
            refused[one["who"]] = [t for t in refused.get(one["who"], []) if now - t < 120] + [now]
            if len(refused[one["who"]]) == 10:
                alert("one person was refused ten times in two minutes", who=one["who"], device=one["device"], app=one["app"])
    elif by == "access-gateway" and event == "session opened":
        waiting.append((time.time() + 10, one))   # the decision point's own record may take a moment longer
    elif by == "device-health" and event == "marked" and (one["risk"] == "high" or one["lost"]):
        alert("a computer is infected" if one["risk"] == "high" else "a computer is lost", device=one["device"], by=one["by"])
    elif by == "plans-data" and event == "data read":
        now, mine = time.time(), taken.setdefault(one["who"], {})
        mine[one["record"]] = now
        for old in [r for r, at in mine.items() if now - at > 120]:
            del mine[old]
        if len(mine) >= MANY:
            alert("one person read far more records than usual", who=one["who"], records=sorted(mine, key=int), app="plans")
            mine.clear()
    elif event in WANTED:
        alert(WANTED[event], source=by, **{k: v for k, v in one.items() if k not in ("event", "time")})


def answer(call):
    if (call.method, call.path) != ("POST", "/records") or call.program not in SOURCES:
        raise No(403, "this store takes records from the programs on its list, and gives none out")
    with turn:
        heard[call.program] = time.time()
        with LOG.open("a") as file:
            for one in call.body["records"]:
                if not isinstance(one, dict) or one.get("event") == "alive":
                    continue
                line = json.dumps({**one, "by": call.program, "came": stamp(), "before": chain["last"]})
                chain["last"] = hashlib.sha256(line.encode()).hexdigest()
                file.write(line + "\n")
                try:
                    look(call.program, one)
                except (KeyError, TypeError, ValueError) as error:   # a record that is damaged says something too
                    alert("a record that nobody can read", source=call.program, kind=type(error).__name__)
    return {"kept": True}


def rounds():
    while True:
        time.sleep(2)
        with turn:
            now = time.time()
            for due, one in [w for w in waiting if w[0] <= now]:
                waiting.remove((due, one))
                if allowed.get(one.get("decision")) != (one.get("who"), one.get("app"), one.get("action"), one.get("device")):
                    alert("a session is open that nobody decided about", session=one.get("session"), who=one.get("who"), app=one.get("app"), device=one.get("device"))
            for source in SOURCES:
                away = now - heard.setdefault(source, now)
                if away > 45 and source not in quiet:
                    quiet.add(source)
                    alert("a source of records has gone quiet", source=source, since=stamp(heard[source]))
                elif away <= 45 and source in quiet:
                    quiet.discard(source)
                    alert("a source of records is back", source=source)


if __name__ == "__main__":
    keep_fresh()
    threading.Thread(target=rounds, daemon=True).start()
    print("decision-log is ready", flush=True)
    serve(answer, callers="/lab/identity-root.pem", known=None)
