"""The case file. Grace leads, with Hana from HR and June, the lawyer. One of them proposes an action with the reason and why nothing milder will do, and another one agrees to it or refuses. Then the program carries it out."""

import calendar
import json
import re
import threading
import time
from pathlib import Path

from common import No, keep, program_call, serve, stamp
from records import Records
from bucket import Archive

DATA, WATCH, OUTSIDE = "https://critical-data.osa.test:8443/", "https://data-watch.osa.test:8443/", "https://mailboxes.labs.test:8443/"
TEAM, STATE, turn = ("grace", "hana", "june"), Path("/state/cases.json"), threading.RLock()
state = json.loads(STATE.read_text()) if STATE.exists() else {"cases": [], "questions": []}
records, holder = Records("cases", sealed=True), Archive("holder", Path("/keys/holder.key").read_text().strip())
ACTIONS = {"look-back": "read the sixty days before", "suspend": "suspend the access, and keep the records", "restore": "give the access back", "recall": "ask in writing for the data to be deleted", "close": "close the case"}


held = set()   # the records that have their hold already


def hold(who):
    """Each record of this person stays, also when its year is over, until somebody lifts the hold."""
    names, bad = holder.first(prefix=f"{who}/"), 0
    for name, version in [n for n in names.items() if n not in held]:
        code, _, _ = holder.call("PUT", f"/activity/{name}", {"legal-hold": "", "versionId": version}, b'<LegalHold xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>ON</Status></LegalHold>')
        bad += code != 200
        if code == 200:
            held.add((name, version))
    if bad:
        raise No(503, f"{bad} records couldn't be put on hold")
    return len(names)


def suspended():
    """Whose access an open case has ended."""
    last = {}
    for case in state["cases"]:
        for one in case["decisions"]:
            if case["state"] == "open" and one["state"] == "agreed" and one["action"] in ("suspend", "restore"):
                last[case["who"]] = one["action"]
    return [who for who, action in last.items() if action == "suspend"]


def go_on():
    """What somebody tries after the suspension is evidence as well, so each new record gets its hold too."""
    while True:
        time.sleep(3)
        with turn:
            people = suspended()
        for who in people:
            try:
                hold(who)
            except (No, OSError) as error:
                print("a hold waits:", str(error)[:120], flush=True)


def carry_out(case, one):
    who = case["who"]
    if one["action"] == "look-back":
        return program_call(WATCH + f"look-back?who={who}")
    if one["action"] == "suspend":
        done = program_call(DATA + "suspend", "POST", {"who": who, "case": case["n"], "contact": "Hana from HR"})
        return {**done, "records on hold": hold(who)}
    if one["action"] == "restore":
        return program_call(DATA + "restore", "POST", {"who": who})
    if one["action"] == "recall":
        got = program_call(OUTSIDE + "please-delete", "POST", {"to": one["about"], "case": case["n"], "discovered": case["discovered"]}, pair=None)
        return {"asked": one["about"], "discovered": case["discovered"], "report by": stamp(when(case["discovered"]) + 72 * 3600), **got}
    still_open(case)
    case["state"] = "closed"
    return {"closed": case["n"]}


def when(text):
    return calendar.timegm(time.strptime(text, "%Y-%m-%dT%H:%M:%SZ"))


def at_work(who):
    return program_call(DATA + f"at-work?who={who}")


def still_open(case):
    if at_work(case["who"])["suspended"]:
        raise No(409, "the access is still suspended. Give it back first, or let the administrator close the account after the last day")


def answer(call):
    with turn:
        said = act(call.person, (call.method, call.path), call.body, call.path.strip("/").split("/"))
        keep(STATE, state)
        return said


def act(who, what, body, parts):
    if what == ("GET", "/questions"):
        return [q for q in state["questions"] if q["to"] == who]
    if what == ("POST", "/answer"):
        one = next((q for q in state["questions"] if q["to"] == who and not q.get("answer")), None) or none("nobody waits for an answer from you")
        one["answer"] = body["text"][:500]
        case = state["cases"][one["case"] - 1]
        case["file"].append({"at": stamp(), "by": who, "says": one["answer"]})
        return {"thank you": "Hana and the others read this before they decide anything"}
    if who in (*TEAM, "omar") and not at_work(who)["yes"]:
        raise No(403, "your access is suspended or closed")
    if who in (*TEAM, "omar") and what == ("POST", "/cases"):
        found = body.get("discovered") or stamp()   # the letter to an authority counts from the discovery, and a case often opens later
        if not time.time() - 30 * 86400 < when(found) <= time.time():
            raise No(400, "the time of the discovery lies in the last thirty days, such as 2026-12-30T09:00:00Z")
        one = {"n": len(state["cases"]) + 1, "state": "open", "who": body["who"], "discovered": found, "opened": stamp(), "by": who, "file": [{"at": stamp(), "by": who, "says": body["why"]}], "decisions": []}
        records.line(who, "case", about=body["who"], case=one["n"], change="opened", why=body["why"])
        state["cases"].append(one)
        return {"case": one["n"], "about": one["who"]}
    if who not in TEAM:
        records.line(who or "nobody", "refused", why="not in the case team", what="/".join(parts))
        raise No(403, "a case is open to Grace, Hana and June alone. A manager hears from Hana what they need to know")
    if what == ("GET", "/cases"):
        return [{k: c[k] for k in ("n", "state", "who", "opened", "by")} for c in state["cases"] if c["who"] != who]
    case = state["cases"][int(parts[1]) - 1] if len(parts) > 1 and re.fullmatch(r"[1-9]\d*", parts[1]) and int(parts[1]) <= len(state["cases"]) else none("there is no such case")
    if case["who"] == who:   # the others lead it, and Hana says so when the time is right
        records.line(who, "refused", why="the case is about this person", what="/".join(parts))
        none("there is no such case")
    if len(parts) == 2:
        return case
    if parts[2] == "note":
        case["file"].append({"at": stamp(), "by": who, "says": body["text"]})
        return {"noted in case": case["n"]}
    if parts[2] == "ask":
        state["questions"].append({"case": case["n"], "from": who, "to": body["who"], "text": body["text"]})
        case["file"].append({"at": stamp(), "by": who, "asks": body["who"], "says": body["text"]})
        return {"asked": body["who"]}
    if case["state"] == "closed":
        raise No(409, "this case is closed")
    if parts[2] == "propose":
        if body["action"] not in ACTIONS:
            raise No(400, f"the actions are {', '.join(ACTIONS)}")
        if not body.get("why") or not body.get("milder"):
            raise No(400, "write down the reason, and why nothing milder will do")
        if body["action"] == "close":
            still_open(case)
        one = {"n": len(case["decisions"]) + 1, "action": body["action"], "about": body.get("about", ""), "why": body["why"], "nothing milder": body["milder"], "proposed by": who, "state": "waits"}
        case["decisions"].append(one)
        return {"waits for a second person": one["n"], "action": ACTIONS[one["action"]]}
    if parts[2] in ("agree", "refuse"):
        waits = [d for d in case["decisions"] if d["state"] == "waits"] or none("nothing waits in this case")
        if not body.get("n") and len(waits) > 1:
            raise No(409, "more than one proposal waits: " + ", ".join(f"{d['n']} {d['action']}" for d in waits) + ". Say which number you mean")
        one = next((d for d in waits if d["n"] == int(body.get("n") or d["n"])), None) or none("no proposal with that number waits")
        if parts[2] == "refuse":   # whoever proposed it can take it back in the same way
            if not body.get("why"):
                raise No(400, "say why")
            records.line(who, "case", about=case["who"], case=case["n"], change=f"refused to {one['action']}", why=body["why"], **{"proposed by": one["proposed by"]})
            one.update(state="refused", because=body["why"], **{"refused by": who, "at": stamp()})
            return one
        if one["proposed by"] == who:
            raise No(403, "somebody else has to agree")
        records.line(who, "case", about=case["who"], case=case["n"], change=one["action"], why=one["why"], **{"proposed by": one["proposed by"]})
        one["result"] = carry_out(case, one)   # when that fails, the proposal still waits
        one.update(state="agreed", **{"agreed by": who, "at": stamp()})
        return one
    raise No(404, "there is nothing here for you")


def none(why):
    raise No(404, why)


threading.Thread(target=go_on, daemon=True).start()
print("cases is ready", flush=True)
serve(answer)
