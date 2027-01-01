"""The log outside both sites. It takes the records of both, applies the same rules to both, and sends an alert to the people on call by two routes."""

import collections
import threading
import time
from pathlib import Path

from common import No, note, stamp
from sites import serve

LOG, guesses, alerts, lock = Path("/evidence"), collections.defaultdict(list), [], threading.Lock()


def alert(what, to=("omar",), **about):
    one = {"time": stamp(), "what": what, **about}
    with lock:
        if any(a["what"] == what and all(a.get(k) == v for k, v in about.items()) and time.time() - a["at"] < 60 for a in alerts):
            return   # the same thing again within a minute
        alerts.append({**one, "at": time.time()})
    note(LOG / "alerts.jsonl", **{k: v for k, v in one.items() if k != "time"})
    for person in to:   # two routes: a message in the on-call app, and a text over the phone network
        for route in ("app", "text"):
            with open(f"/phones/{person}/{route}", "a") as phone:
                phone.write(f"{one['time']} {what}{' ' + str(about) if about else ''}\n")


def take(ask):
    for one in ask.body:
        source = str(one["source"])
        site = source.partition("-")[0] if source.startswith(("north", "south")) else "third"
        note(LOG / f"{site}.jsonl", written=one["time"], **{k: v for k, v in one.items() if k != "time"})
        if one.get("why") == "wrong password":   # one rule for both sites
            recent = guesses[site, one["name"]] = [t for t in guesses[site, one["name"]] if time.time() - t < 300] + [time.time()]
            if len(recent) >= 10:
                alert("ten wrong passwords for one name", site=site, name=one["name"])
        if one.get("alert"):
            about = {k: v for k, v in one.items() if k not in ("time", "source", "what", "alert")}
            alert(one["what"], ("omar", "mei"), site=about.pop("at", site), **about)
    return {"taken": len(ask.body)}


def answer(ask):
    if ask.path == "/records" and ask.program:
        return take(ask)
    if ask.path == "/alerts" and ask.program in ("failover", "site-code"):
        alert(ask.body.pop("what"), tuple(ask.body.pop("to", ("omar",))), **ask.body)
        return {"sent": True}
    if ask.path == "/alerts" and ask.person in ("omar", "mei", "ines", "noor", "idris"):
        return [{k: v for k, v in a.items() if k != "at"} for a in alerts[-20:]]
    raise No(403, "programs write here, and the people on call read the alerts")


print("the log is ready", flush=True)
serve(answer)
