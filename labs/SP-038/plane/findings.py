"""
The findings platform. It keeps one record for each system, the flaws that each one has, who has to fix them by when, and what was agreed instead.
An hour of the pattern lasts HOUR seconds here, and a day has 24 of them. A finding closes when the system's agent and the scanner both see the mended version run, and never by hand. No answer closes nothing.
"""

import json
import os
import threading
import time
from pathlib import Path

from common import No, keep, keep_fresh, note, program_call, serve, stamp

HOUR, STATE, ALERTS, NEWS = float(os.environ.get("HOUR", "10")), Path("/state/findings.json"), "/evidence/alerts.jsonl", "https://feeds.labs.test:8443/"
ESTATE = json.loads(Path("/estate.json").read_text())
SECURITY, OPERATIONS, RISK, ADMINISTRATORS = "grace", "omar", "paul", ("mei", "noor")
LADDER = ((24, "the infrastructure director"), (48, "the CTO"), (72, "the CISO"))
PASSWORD = {"id": "FACTORY-PASSWORD", "cvss": 9.0, "epss": 0.0, "exploit": True, "about": "The password that it was sold with still opens it. No update mends that"}
state = {"times": {"now": 4, "soon": 48, "web": 120, "critical": 168, "routine": 336}, "flaws": [], "attacked": [], "read": None, "count": 0, "findings": {}, "exceptions": {}, "blocks": {},
         "systems": {name: {**about, "listed": True} for name, about in ESTATE.items()}}
if STATE.exists():
    state.update(json.loads(STATE.read_text()))
lock = threading.RLock()


def alert(text, to, **what):
    note(ALERTS, alert=text, to=to, **what)


def limit(flaw, system):
    """Under attack means hours on any system. After that it counts whether the internet reaches the system and whether anybody can use the flaw. The severity score comes last."""
    exposed, usable, critical = system.get("exposure") == "internet", flaw.get("exploit"), flaw["cvss"] >= 9
    if flaw["id"] in state["attacked"] or exposed and (usable or critical):
        return "now"
    return "web" if exposed else "soon" if usable else "critical" if critical else "routine"


def judge(name):
    """Compares what a system reports with the flaws that are known. It opens findings, moves their due times and closes them."""
    system, now = state["systems"][name], time.time()
    if not system.get("last"):
        return
    for flaw in [*state["flaws"], PASSWORD]:
        if flaw is PASSWORD:
            has, why = system.get("factory password"), "the scanner signed in with it"
            unknown = has is None
        else:
            installed, running, seen = ((system.get(k) or {}).get(flaw["package"]) for k in ("installed", "running", "seen"))
            has = any(v in flaw["versions"] for v in (installed, running, seen))
            unknown = not has and bool(installed) and not (running and seen)   # somebody hasn't answered yet, and that is no proof
            why = f"{running} runs" if installed in flaw["versions"] else f"{installed} is installed, and {running} still runs: it needs a restart" if running in flaw["versions"] else f"the agent reports {running}, and the scanner's last look still saw {seen}"
        key = f"{flaw['id']} {name}"
        found = state["findings"].get(key)
        if has and (not found or found["state"] == "closed"):
            state["count"] += 1
            found = state["findings"][key] = {"n": state["count"], "flaw": flaw["id"], "system": name, "state": "open", "opened": now, "told": [], "limit": None}
        if not found or found["state"] == "closed" or unknown:
            continue
        if not has:
            found.update(state="closed", closed=now, why=f"the agent and the scanner agree: {system.get('running', {})}" if flaw is not PASSWORD else "the scanner can't sign in with it any more")
            note(ALERTS, closed=found["n"], flaw=flaw["id"], system=name, after=f"{(now - found['opened']) / HOUR:.0f} hours")
            continue
        found["why"], which = why, limit(flaw, system)
        if which != found["limit"]:
            due = now + state["times"][which] * HOUR
            found.update(limit=which, due=min(due, found.get("due", due)))
            if which == "now":
                alert("a flaw that can't wait", OPERATIONS, finding=found["n"], flaw=flaw["id"], system=name, owner=system.get("owner"), attacked=flaw["id"] in state["attacked"], due=stamp(found["due"]))


def ordered():
    """What to fix first. The clock decides, then attacks, then the internet, then the system's importance and how likely an attack is. The score comes last."""
    flaws = {f["id"]: f for f in [*state["flaws"], PASSWORD]}
    rows = [dict(f, **{k: flaws.get(f["flaw"], PASSWORD).get(k) for k in ("cvss", "epss")}, owner=state["systems"][f["system"]].get("owner"), attacked=f["flaw"] in state["attacked"], exposure=state["systems"][f["system"]].get("exposure"))
            for f in state["findings"].values() if f["state"] != "closed"]
    rows.sort(key=lambda r: (state["times"][r["limit"]], not r["attacked"], r["exposure"] != "internet", -state["systems"][r["system"]].get("importance", 3), -r["epss"], -r["cvss"]))
    return [{k: r.get(k) for k in ("n", "flaw", "system", "owner", "exposure", "attacked", "cvss", "state", "why")} | {"limit": f"{state['times'][r['limit']]} hours", "left": f"{(r['due'] - time.time()) / HOUR:.0f} hours"} for r in rows]


def by_number(n):
    return next((f for f in state["findings"].values() if f["n"] == int(n)), None) or refuse(404, f"there is no finding {n}")


def refuse(code, why):
    raise No(code, why)


def only(call, *people):
    if call.person not in people:
        refuse(403, f"this is for {' or '.join(p.capitalize() for p in people)}")


def answer(call):
    with lock:
        said = act(call)
        keep(STATE, state)
        return said


def act(call):
    what, who, body, systems = (call.method, call.path), call.person, call.body, state["systems"]
    if call.program:
        if what == ("POST", "/report") and call.program in ESTATE:
            systems[call.program].update(installed=body["installed"], running=body["running"], strange=body["strange"], last=time.time())
            if body["strange"] and body["strange"] != systems[call.program].get("told"):
                alert("a file that no package brought", OPERATIONS, system=call.program, files=body["strange"], copy=body.get("copy"))
            systems[call.program]["told"] = body["strange"]
            judge(call.program)
            return {"written": True}
        if what == ("POST", "/scan") and call.program == "scanner":
            for one in body:
                name = one["name"]
                if name not in systems:
                    systems[name] = {"listed": False, "owner": None, "exposure": "unknown", "first seen": stamp()}
                    alert("a system that nobody listed", ADMINISTRATORS[0], system=name, address=one["address"], runs=one["running"])
                systems[name].update(seen=one["running"], looked=time.time())
                if one["factory password"] is not None:
                    systems[name]["factory password"] = one["factory password"]
                if name not in ESTATE:   # it has no agent, so the scanner's own look is all there is
                    systems[name].update(installed=one["running"], running=one["running"], last=time.time())
                judge(name)
            return {"written": len(body)}
        if what == ("GET", "/blocks") and call.program == "greeting":
            return list(state["blocks"].values())
        if what == ("POST", "/alert") and call.program == "patch":
            return alert(body.pop("alert"), body.pop("to"), **body) or {"written": True}
        refuse(403, "that isn't for this program")
    if what == ("GET", "/systems"):
        return {n: {"owner": s.get("owner"), "exposure": s.get("exposure"), "importance": s.get("importance"), "listed": s["listed"], "runs": s.get("running"),
                    "last look": f"{time.time() - s['last']:.0f} s ago" if s.get("last") else "never: no agent and no scan" + (f". Unsupported, replace by {s['replace by']}" if s.get("unsupported") else "")} for n, s in systems.items()}
    if what == ("GET", "/where"):
        return [n for n, s in systems.items() if call.query["version"] in ((s.get("running") or {}).get(call.query["package"]), (s.get("installed") or {}).get(call.query["package"]))]
    if what == ("GET", "/findings"):
        return ordered()
    if what == ("GET", "/news"):
        return {"read": state["read"], "flaws": state["flaws"], "attacked": state["attacked"]}
    if what == ("GET", "/times"):
        return state["times"]
    if what == ("POST", "/times"):
        only(call, SECURITY)
        if body["which"] not in state["times"] or not 1 <= int(body["hours"]) <= 720:
            refuse(400, f"the limits are {', '.join(state['times'])}, in hours")
        state["times"][body["which"]] = int(body["hours"])
        note(ALERTS, changed="fix times", by=who, times=state["times"])
        return state["times"]
    if what == ("POST", "/systems"):
        only(call, *ADMINISTRATORS)
        if body["system"] not in systems or body["exposure"] not in ("internet", "inside", "isolated"):
            refuse(400, "name a system that a scan has found, its owner, and whether it is on the internet, inside or isolated")
        if systems[body["system"]]["listed"]:
            refuse(409, f"{body['system']} is on the list already, with an owner. This gives a new system its first one")
        systems[body["system"]].update(owner=body["owner"], exposure=body["exposure"], importance=2, listed=True)
        judge(body["system"])
        return systems[body["system"]]
    if what == ("GET", "/rules"):
        return state["blocks"]
    if what == ("POST", "/rules"):
        only(call, OPERATIONS)
        if len(body["word"]) < 6 or not body["why"]:
            refuse(400, "a rule needs a word of six letters or more, or it stops ordinary calls. It needs a reason too")
        state["blocks"][body["word"]] = {"word": body["word"], "why": body["why"], "by": who, "since": stamp()}
        note(ALERTS, blocked=body["word"], by=who, why=body["why"])
        return state["blocks"][body["word"]]
    if what == ("DELETE", "/rules"):
        only(call, OPERATIONS)
        if leans := [e["finding"] for e in state["exceptions"].values() if e["state"] == "approved" and e["block"] == call.query["word"]]:
            refuse(409, f"finding {leans[0]} was accepted because this rule stands. End that first")
        note(ALERTS, unblocked=call.query["word"], by=who)
        return state["blocks"].pop(call.query["word"], None) or refuse(404, "there is no such rule")
    if what == ("GET", "/exceptions"):
        return state["exceptions"]
    if what == ("POST", "/exceptions"):
        found, days = by_number(body["finding"]), int(body["days"])
        if who not in (systems[found["system"]].get("owner"), *ADMINISTRATORS):
            refuse(403, "the system's owner or an administrator asks for an exception")
        if not 1 <= days <= 90 or not body["why"] or body["block"] not in state["blocks"]:
            refuse(400, "an exception needs a reason, a rule that blocks the attack today, and an end within 90 days")
        if found["flaw"] != body["block"]:
            refuse(400, f"that rule stops another attack. This finding is about {found['flaw']}")
        if not systems[found["system"]].get("behind"):
            refuse(400, f"{found['system']} isn't behind the web filter, so no rule there protects it. Mend it, or take it off the network")
        n = str(len(state["exceptions"]) + 1)
        state["exceptions"][n] = {"n": int(n), "finding": found["n"], "asked by": who, "why": body["why"], "block": body["block"], "days": days, "state": f"waits for {RISK.capitalize()}"}
        return state["exceptions"][n]
    if what == ("POST", "/exceptions/approve"):
        only(call, RISK)
        one = state["exceptions"].get(str(body["n"])) or refuse(404, "there is no such exception")
        if one["asked by"] == who:
            refuse(403, "nobody approves their own exception")
        if not one["state"].startswith("waits"):
            refuse(409, "that one is decided already. Whoever still needs it asks again")
        one.update(state="approved", ends=time.time() + one["days"] * 24 * HOUR)
        by_number(one["finding"])["state"] = "accepted"
        note(ALERTS, accepted=one["finding"], by=who, until=stamp(one["ends"]))
        return one
    refuse(404, "there is nothing here")


def clock():
    """Reads the news, hands an overdue finding up the ladder, and ends an exception on its day."""
    read = 0
    while time.sleep(1) or True:
        if time.time() - read > HOUR:
            try:
                flaws, attacked = (json.loads(program_call(NEWS + f, raw=True)) for f in ("flaws.json", "attacked.json"))
                with lock:
                    if (flaws, attacked) != (state["flaws"], state["attacked"]):
                        note(ALERTS, news=[f["id"] for f in flaws if f not in state["flaws"]], attacked=[a for a in attacked if a not in state["attacked"]])
                    state.update(flaws=flaws, attacked=attacked, read=stamp())
                    [judge(name) for name in state["systems"]]
            except (No, OSError, ValueError) as error:
                print("no news:", error, flush=True)
            read = time.time()
        with lock:
            for one in state["exceptions"].values():
                if one["state"] == "approved" and time.time() > one["ends"]:
                    one["state"] = "over"
                    if (found := by_number(one["finding"]))["state"] == "accepted":
                        found["state"] = "open"
                        alert("an exception is over, and the flaw is still there", RISK, finding=found["n"], system=found["system"], block=one["block"])
            for f in state["findings"].values():
                if f["state"] == "open" and f["limit"] == "now":
                    for hours, whom in LADDER:
                        if hours not in f["told"] and time.time() - f["opened"] > hours * HOUR:
                            f["told"].append(hours)
                            alert(f"a finding is open after {hours} hours", whom, finding=f["n"], flaw=f["flaw"], system=f["system"], owner=state["systems"][f["system"]].get("owner"))
            keep(STATE, state)


if __name__ == "__main__":
    keep_fresh()
    threading.Thread(target=clock, daemon=True).start()
    print("findings is ready", flush=True)
    serve(answer)
