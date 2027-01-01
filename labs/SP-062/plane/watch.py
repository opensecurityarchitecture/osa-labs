"""Watches the data more than the people. It compares each person's use with what the role usually does, and looks for a false customer, a stopped file and a link without an end.

Whoever searches here is recorded as well. A day of the pattern lasts ten minutes in this lab, and a week lasts one minute.
"""

import calendar
import hashlib
import hmac
import json
import secrets
import statistics
import threading
import time
from pathlib import Path

from common import No, note, program_call, serve, stamp
from records import Records

DATA, ROUTES, TEAM = "https://critical-data.osa.test:8443/", "https://routes.osa.test:8443/", ("grace", "hana", "june")
DAY, WEEK, MANY, told, records = 600, 60, 3, set(), Records("watch")
history = [json.loads(x) for x in Path("/history/history.jsonl").read_text().splitlines()]   # sixty days of made-up records from before the lab began
begun, SALT = stamp(), secrets.token_bytes(16)


def usual():
    """What each role does with critical data in a day: the middle of all its days."""
    days = {}
    for h in history:
        if h["act"] in ("open", "export"):
            key = (h["role"], h["who"], h["day"])
            days[key] = days.get(key, 0) + h["count"]
    return {role: statistics.median(n for (r, _, _), n in days.items() if r == role) for role in {k[0] for k in days}}


USUAL = usual()


def lines():
    return [json.loads(x) for name in ("data", "routes", "cases") if (f := Path(f"/seen/{name}.jsonl")).exists() for x in f.read_text().splitlines()]


def alert(key, text, **what):
    if key not in told:
        told.add(key)
        note("/evidence/alerts.jsonl", alert=text, **what)


def look():
    new = [r for r in lines() if r["time"] >= max(begun, stamp(time.time() - DAY))]
    for who in {r["who"] for r in new}:
        own = [r for r in new if r["who"] == who and r["act"] in ("open", "export") and r["count"]]
        for night in (False, True):
            some = [r for r in own if (r["hour"] < 6 or r["hour"] >= 22) == night]
            n, normal = sum(r["count"] for r in some), USUAL.get(own[0]["role"] if own else "", 10)
            if n > normal * (1 if night else MANY):
                alert(("much", who, night, some[0]["time"]), "far more records than this role usually opens" + (", and at night" if night else ""), who=who, records=n, usual=normal, sets=sorted({r["what"] for r in some}))
        for r in own:
            if r.get("decoy"):
                alert(("decoy", who, r["time"]), "somebody opened a customer who doesn't exist", who=who, set=r["what"], number=r["decoy"])
        for r in new:
            if r["who"] == who and r["act"] == "stopped":
                alert(("stopped", who, r["time"]), "a file was stopped on its way out", who=who, to=r["to"], sets=r["sets"], reason=r["reason"])


def deletions():
    """The store writes its own log. A record can't be deleted before its time, and whoever tries is worth a question."""
    log = Path("/seen/store/access.log")
    for line in log.read_text().splitlines() if log.exists() else []:
        if " s3_DeleteObject" not in line and " s3_PutObject " not in line:
            continue
        when, rest = line.split("[", 1)[1].split("] ", 1)
        at, words = stamp(calendar.timegm(time.strptime(when.split()[0], "%d/%B/%Y:%H:%M:%S"))), rest.split()
        if at >= begun and "s3_PutObject" in words:
            if words[1] != "writer":
                alert(("over", words[2]), "somebody else wrote into the store of the records", who=words[1], record=words[4])
        elif at >= begun:   # the address, the account, the number of the request, the act, the record
            alert(("delete", words[2]), "somebody tried to delete a record", who=words[1], record=words[4])


def weekly():
    for one in program_call(ROUTES + "links"):
        if not one["ends"]:
            alert(("link", one["n"], one["since"]), "a link has no end", who=one["by"], link=one["n"], to=one["to"], set=one["set"], since=one["since"][:10])
    for who, one in program_call(DATA + "staff").items():
        if one.get("last day") and not one.get("closed") and one["last day"] < stamp()[:10]:
            alert(("late", who), "somebody has left, and the account is open", who=who, day=one["last day"])
        if one.get("last day"):
            alert(("leaves", who, one["last day"]), "somebody with critical data leaves. Look back over sixty days", who=who, day=one["last day"])


def watching():
    last = 0
    while True:
        try:
            look()
            deletions()
            if time.time() - last > WEEK:
                weekly()
                last = time.time()
        except (No, OSError, ValueError, KeyError) as error:
            print("later:", type(error).__name__, str(error)[:150], flush=True)
        time.sleep(2)


def look_back(who):
    """Sixty days in one page: what left, how, and on which days it was most."""
    own = [h for h in history if h["who"] == who and h["day"] >= -60] + [{"day": 0, "act": r["act"], "what": r.get("what") or r.get("to"), "count": r.get("count", 1), "to": r.get("to")} for r in lines() if r["who"] == who and r["act"] in ("open", "export", "send", "stopped", "share")]
    out = {}
    for h in own:
        kind = out.setdefault(h["act"], {"times": 0, "records": 0, "to": []})
        kind["times"] += 1
        kind["records"] += h["count"]
        if h.get("to") and h["to"] not in kind["to"]:
            kind["to"].append(h["to"])
    most = sorted(((sum(h["count"] for h in own if h["day"] == d and h["act"] in ("open", "export")), d) for d in {h["day"] for h in own}), reverse=True)[:3]
    return {"who": who, "days": 60, "goes back": -min((h["day"] for h in own), default=0), "by act": out, "most records in a day": [{"days ago": -d if d < 0 else 0, "records": n} for n, d in most]}


def shown(r):
    """A line without the person. The same person keeps the same sign until the watch starts again, so a habit can be seen and a name can't."""
    return {"person": hmac.new(SALT, r["who"].encode(), hashlib.sha256).hexdigest()[:6], **{k: r[k] for k in ("time", "act", "what", "count", "role", "hour") if k in r}}


def answer(call):
    who, what = call.person, (call.method, call.path)
    if who in (*TEAM, "omar") and what != ("GET", "/mine") and not program_call(DATA + f"at-work?who={who}")["yes"]:
        raise No(403, "your access is suspended or closed")
    if what == ("GET", "/mine"):   # also what others did about this person. A case is the exception, and Hana tells the person about that
        return [{k: v for k, v in r.items() if k not in ("decoy", "salt")} for r in lines() if r["who"] == who or r.get("about") == who and r["act"] != "case" and r["act"] != "refused"][-20:]
    if what == ("GET", "/acts"):
        return sorted({r["act"] for r in lines()} | {h["act"] for h in history})
    if what == ("GET", "/alerts") and who in (*TEAM, "omar"):
        file = Path("/evidence/alerts.jsonl")
        return [json.loads(x) for x in file.read_text().splitlines()[-200:]] if file.exists() else []
    if what == ("GET", "/look-back") and who == "data-cases.osa.test":   # only through a case
        return look_back(call.query["who"])
    if what == ("GET", "/records") and who == "omar":   # security operations see the use of a set. A search for one person needs a case
        if "who" in call.query:
            records.line(who, "refused", why="a search for one person needs a case", about=call.query["who"])
            raise No(403, "a search for one person needs a case, with two people behind it")
        records.line(who, "search", what=call.query.get("set", "all"))
        return [shown(r) for r in lines() if r["act"] != "case" and call.query.get("set") in (None, r.get("what"))][-40:]
    records.line(who or "nobody", "refused", why="no right to these records", what=call.path)
    raise No(403, "these records are open to security operations and to a case")


threading.Thread(target=watching, daemon=True).start()
print("watch is ready", flush=True)
serve(answer)
