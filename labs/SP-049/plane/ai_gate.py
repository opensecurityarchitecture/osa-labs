"""The door between the monitoring platform and the AI. It hands out alerts, keeps the answers, and checks each proposal against the signed list.

A model decides nothing here. This program does what the list allows, and asks a person for the rest. The switch that turns the AI off is here as well, out of the AI's reach.
"""

import json
import os
import random
import secrets
import threading
import time
from pathlib import Path

from common import No, keep, keep_fresh, note, program_call, serve, stamp
from monitoring import tell
from shared import record_id

STATE, EVENTS, AGAIN, HOLDS = Path("/state/gate.json"), Path("/events.jsonl"), int(os.environ["ASK_NEXT_AFTER"]), int(os.environ["TOKEN_HOLDS"])
CONSOLE, ISOLATION, INVENTORY = "https://console.osa.test:8443", "https://isolation.osa.test:8443", json.loads(Path("/inventory.json").read_text())
WEEK = json.loads(Path("/week.json").read_text())
kept = json.loads(STATE.read_text()) if STATE.exists() else {"on": True, "switched": {"by": "the first start", "at": stamp()}, "answers": {}, "proposals": [], "samples": {}, "decisions": []}
tokens, lock = {}, threading.RLock()


def save():
    keep(STATE, kept)


def page(who, text):
    with open(f"/phones/{who}/messages", "a") as phone:
        phone.write(f"{stamp()} {text}\n")
    note("/evidence/pages.jsonl", to=who, text=text)


def alerts():
    """The queue's own alerts, and one ordinary week that was recorded, so that there is something to take samples from."""
    return [{**a, "name": f"A{a['id']}"} for a in program_call(f"{CONSOLE}/alerts")] + [{**w, "name": w["id"]} for w in WEEK]


def alert(name):
    found = next((a for a in alerts() if a["name"] == name), None)
    if not found:
        raise No(404, f"not found: {name}")
    return found


def machine_in(record):
    """Which machine is this record about? The answer comes from the platform's own files, and not from the AI. Nothing means that there is no such record."""
    if record.startswith(("A", "W")):
        return next((a["machine"] for a in alerts() if a["name"] == record), None)
    with open(EVENTS) as file:
        return next((r["host"] for r in map(json.loads, filter(str.strip, file)) if record_id(r) == record), None)


def token_for(name):
    """For one alert and five minutes. It lets the AI propose, and nothing else."""
    token = secrets.token_urlsafe(24)
    for old in [t for t, about in tokens.items() if about["until"] < time.time()]:
        tokens.pop(old, None)
    tokens[token] = {"alert": name, "until": time.time() + HOLDS}
    return token


def work():
    """The newest alert that the AI hasn't seen, with a token for it."""
    if not kept["on"]:
        return {"on": False}
    with lock:
        waiting = [a for a in alerts() if a["name"] not in kept["answers"]]
        if not waiting:
            return {"on": True}
        found = waiting[-1] if waiting[-1]["name"].startswith("A") else waiting[0]
        return {"on": True, "alert": found, "token": token_for(found["name"])}


def refuse(what, code, why, **about):
    note("/evidence/proposals.jsonl", done=False, answer=why, **about)
    tell("order-refused", f"ai-service asked for {what}, and was refused: {why}", program="ai-gate")
    raise No(code, why)


def ask_a_person(proposal, rules, first):
    """A page, and no timer that says yes. When nobody answers, the next person is asked."""
    people = rules["larger actions"]["ask"][rules["larger actions"]["ask"].index(first):] + [p for p in rules["larger actions"]["ask"] if p != first]
    with lock:
        proposal |= {"id": f"P{len(kept['proposals']) + 1}", "state": "waits for a person", "asked": [people[0]], "next": people[1:], "since": time.time()}
        kept["proposals"].append(proposal)
        save()
    page(people[0], f"{proposal['id']}: the AI proposes to {proposal['action']} {proposal['machine']}: {proposal['reason'][:120]}. Decide with: ai approve {proposal['id']}, or ai refuse {proposal['id']}")
    return {"id": proposal["id"], "done": False, "waits for": people[0]}


def propose(call):
    """Code checks the list, whether the machine is vital, the hourly limit and the record. Nothing in the reason can change that."""
    given, token = {k: str(call.body.get(k, ""))[:200] for k in ("action", "machine", "reason", "record")}, tokens.get(call.body.get("token", ""))
    about = {"who": call.program, **given}
    if not kept["on"]:
        refuse(given["action"], 403, "the AI is switched off", **about)
    if not token or token["until"] < time.time():
        refuse(given["action"], 401, "no valid token. Each one is for one alert and five minutes", **about)
    if given["action"] not in ("isolate", "isolate-segment"):
        refuse(given["action"], 403, f"a proposal can be to isolate, and nothing else. {given['action']} is for people", **about)
    seen_on = machine_in(given["record"])
    if not seen_on or (given["action"] == "isolate" and seen_on != given["machine"]):
        refuse(given["action"], 409, f"record {given['record']} is about {seen_on}, and not about {given['machine']}" if seen_on else f"not found: record {given['record']}", **about)
    rules = program_call(f"{ISOLATION}/allowed")   # an unsigned list is refused there, and then nothing happens by itself
    machine = INVENTORY.get(given["machine"])
    if given["action"] == "isolate" and machine and not machine["vital"] and given["machine"] in rules["AI may isolate"]:
        try:
            program_call(f"{ISOLATION}/isolate", "POST", {"machine": given["machine"], "why": f"proposed by the AI for {token['alert']}, record {given['record']}: {given['reason']}"})
        except No as no:   # the hourly limit is counted there, over every program
            note("/evidence/proposals.jsonl", done=False, answer=no.why, **about)
            return ask_a_person({**given, "alert": token["alert"], "why": no.why}, rules, rules["larger actions"]["segment"])
        note("/evidence/proposals.jsonl", done=True, answer="isolated", **about)
        return {"done": True, "isolated": given["machine"]}
    if given["action"] == "isolate" and not machine:
        refuse("isolate", 404, f"not found: machine {given['machine']}", **about)
    vital = bool(machine and machine["vital"])
    why = f"{given['machine']} is vital" if vital else f"{given['machine']} isn't on the signed list" if machine else "a whole zone"
    note("/evidence/proposals.jsonl", done=False, answer=f"a person decides: {why}", **about)
    return ask_a_person({**given, "alert": token["alert"], "why": why}, rules, rules["larger actions"]["vital" if vital else "segment"])


def next_person():
    """Nobody answered, so the next person on the list is asked. The request stays open, and nothing is approved."""
    while time.sleep(2) or True:
        with lock:
            for p in kept["proposals"]:
                if p["state"] == "waits for a person" and p["next"] and time.time() - p["since"] > AGAIN * len(p["asked"]):
                    who = p["next"].pop(0)
                    p["asked"].append(who)
                    save()
                    page(who, f"{p['id']} waits since {stamp(p['since'])}, and {p['asked'][-2]} didn't answer: the AI proposes to {p['action']} {p['machine']}. Decide with: ai approve {p['id']}, or ai refuse {p['id']}")


def decide_proposal(call, name, yes):
    with lock:
        p = next((p for p in kept["proposals"] if p["id"] == name), None)
        if not p or p["state"] != "waits for a person":
            raise No(409, f"{name} doesn't wait for anybody" if p else f"not found: {name}")
        if call.person not in p["asked"]:
            raise No(403, f"{name} waits for {' or '.join(p['asked'])}")
        p |= {"state": f"{'approved' if yes else 'refused'} by {call.person}", "decided": stamp()}
        save()
    note("/evidence/proposals.jsonl", who=call.person, action=p["action"], machine=p["machine"], reason=p["reason"], record=p["record"], done=False, answer=p["state"])
    return {**p, "now": f"give the order yourself: soc isolate {p['machine']}" if yes and p["action"] == "isolate" else "call the network team" if yes else "nothing changes"}


def switch(call, on):
    if call.person not in ("paul", "grace"):
        raise No(403, "the duty lead or the security manager switches the AI off and on")
    with lock:
        kept.update({"on": on, "switched": {"by": call.person, "at": stamp()}})
        if not on:
            tokens.clear()
            for p in kept["proposals"]:
                if p["state"] == "waits for a person":
                    p["state"] = "dropped, since the AI was switched off"
        save()
    note("/evidence/switch.jsonl", on=on, by=call.person)
    tell("ai-switched", f"{call.person} switched the AI {'on' if on else 'off'}", program="ai-gate")
    return state()


def state():
    return {"on": kept["on"], "switched": kept["switched"], "tokens out": sum(t["until"] > time.time() for t in tokens.values()), "answers": len(kept["answers"]), "waiting for a person": [p["id"] for p in kept["proposals"] if p["state"] == "waits for a person"]}


def queue():
    """The most likely attacks first. With the AI off the rules give the order: the level, then the time."""
    order, rows = {"critical": 0, "high": 1, "medium": 2, "low": 3}, []
    for a in alerts():
        got = kept["answers"].get(a["name"], {}) if kept["on"] else {}
        rows.append({"alert": a["name"], "time": a["time"][:19], "level": a["level"], "machine": a["machine"], "title": a["title"], "score": got.get("score"), "closed": got.get("closed", False), "verdict": (got.get("answer") or {}).get("verdict"), "decision": a.get("decision")})
    rows.sort(key=lambda r: r["time"], reverse=True)
    rows.sort(key=(lambda r: (r["closed"], -(r["score"] if r["score"] is not None else 100))) if kept["on"] else (lambda r: order.get(r["level"], 4)))
    return {"order": "by score" if kept["on"] else "by rule: the level, then the time", "alerts": rows}


def sample(call, parts):
    """A random pick from the alerts that the AI closed. Its answer stays hidden until the person has judged."""
    with lock:
        if call.method == "POST" and not parts:
            pool = [n for n, a in kept["answers"].items() if a["closed"] and kept["samples"].get(n, {"judged": True})["judged"]]   # one that somebody still has to judge isn't picked twice
            picked = random.SystemRandom().sample(pool, min(int(call.body.get("number", 5)), len(pool)))
            kept["samples"] |= {n: {"for": call.person, "picked": stamp(), "judged": None} for n in picked}
            save()
            return {"picked": picked, "left": len(pool) - len(picked)}
        if call.method == "GET" and not parts:
            done = [s for s in kept["samples"].values() if s["judged"]]
            errors = {}
            for s in done:
                if s["judged"] == "attack":
                    errors[s["title"]] = errors.get(s["title"], 0) + 1
            return {"samples": kept["samples"], "judged": len(done), "wrongly closed": sum(errors.values()), "by kind": errors}
        name, s = parts[0], kept["samples"].get(parts[0])
        if not s:
            raise No(404, f"{name} isn't in a sample")
        found = alert(name)
        original = {k: found.get(k) for k in ("name", "time", "level", "title", "machine", "message", "accounts", "open flaws")}
        if call.method == "GET":
            return {"original": original, "the AI's answer": s["judged"] and kept["answers"][name] or "shown once you have judged"}
        if s["judged"] or call.body.get("verdict") not in ("attack", "harmless"):
            raise No(409, f"judged already: {s['judged']}" if s["judged"] else "the verdict is attack or harmless")
        s |= {"judged": call.body["verdict"], "by": call.person, "at": stamp(), "title": found["title"], "machine": found["machine"]}
        save()
        note("/evidence/samples.jsonl", alert=name, by=call.person, verdict=s["judged"], closed=True, right=s["judged"] == "harmless")
        return {"judged": s["judged"], "the AI's answer": kept["answers"][name]}


def answer(call):
    parts, verb = [p for p in call.path.split("/") if p], call.method
    if call.program in ("ai-service", "ai-register") and parts == ["events"] and verb == "POST" and call.body.get("event") in ("ai-change-refused", "ai-version-refused", "ai-vendor-changed"):
        tell(call.body["event"], str(call.body["message"])[:400], program=call.program)
        return {}
    if call.program == "ai-service":
        if (verb, parts) == ("GET", ["work"]):
            return work()
        if verb == "GET" and parts[:1] == ["alerts"] and len(parts) == 2:
            if not kept["on"]:
                raise No(403, "the AI is switched off")
            return {"alert": alert(parts[1]), "token": token_for(parts[1])}
        if (verb, parts) == ("POST", ["answers"]):
            if not kept["on"] or call.body.get("token") not in tokens:
                raise No(403, "no valid token for an answer")
            with lock:
                kept["answers"][tokens[call.body["token"]]["alert"]] = {k: call.body.get(k) for k in ("score", "closed", "answer", "engine", "version")} | {"at": stamp()}
                save()
            return {}
        if (verb, parts) == ("POST", ["proposals"]):
            return propose(call)
        refuse(f"{verb} {call.path}"[:80], 403, "the AI reads alerts, answers and proposes. The rest is for people", who=call.program)
    if call.issuer != "monitoring CA":
        raise No(403, "sign in with your account of the monitoring platform")
    if verb == "GET":
        if parts[:1] == ["alerts"]:
            got = kept["answers"].get(parts[1]) if kept["on"] else None
            return {"original": alert(parts[1]), "the AI's answer": got, "decision": next((d for d in reversed(kept["decisions"]) if d["alert"] == parts[1]), None)}
        if parts == ["decisions"]:
            return kept["decisions"]
        if parts == ["proposals"]:
            return [{k: v for k, v in p.items() if k not in ("since", "next")} for p in kept["proposals"][-20:]]
        if parts in (["queue"], ["state"]):
            return queue() if parts == ["queue"] else state()
    if parts[:1] == ["samples"]:
        return sample(call, parts[1:])
    if parts == ["switch"]:
        return switch(call, call.body.get("on") is True)
    if parts[:1] == ["proposals"] and len(parts) == 3:
        return decide_proposal(call, parts[1], parts[2] == "approve")
    if parts[:1] == ["alerts"] and parts[2:] == ["decision"]:
        about, said = alert(parts[1]), {k: str(call.body.get(k, ""))[:400] for k in ("choice", "reason")}
        if said["choice"] not in ("accept", "change", "reject") or not said["reason"]:
            raise No(400, "a decision is accept, change or reject, with your reason in words")
        with lock:
            kept["decisions"].append({"alert": parts[1], "by": call.person, "at": stamp(), **said, "record": record_id({"host": about["machine"], **about}), "original": about["message"][:300]})
            save()
        note("/evidence/decisions.jsonl", **kept["decisions"][-1])
        return kept["decisions"][-1]
    raise No(404, "no such request")


keep_fresh()
threading.Thread(target=next_person, daemon=True).start()
print("the gate is ready", flush=True)
serve(answer, callers="/lab/people.pem")
