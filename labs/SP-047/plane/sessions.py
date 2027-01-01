"""The session manager. It knows each agent and tool that somebody has approved, signs a person in for a task, and gives one task to one empty sandbox.

It also exchanges tokens. The gateway shows the token of a session and gets one for a single tool server, for two minutes. The new token names the person and the agent that acts for them.
"""

import hashlib
import json
import threading
import time
from pathlib import Path

from common import No, keep, note, program_call, serve, signed, stamp, still_connected
from passes import make_pass, read_pass

KEY, PUB, STATE, RELEASES, POLICY = "/keys/sign.pem", "/lab/sessions.pub", Path("/state/sessions.json"), Path("/releases"), Path("/policy/gateway.rego")
BOXES, LASTS, turn = [f"sandbox-{n}.osa.test" for n in (1, 2, 3, 4)], 120, threading.RLock()
GATE, OWNER, ARCHITECT, WATCH = "tool-gateway.osa.test", "ines", "noor", "omar"
state = json.loads(STATE.read_text()) if STATE.exists() else {**json.loads(Path("/registry.json").read_text()), "stopped": {}, "sessions": [], "last": 0}
LOG = Path("/evidence/sessions.jsonl")
state["last"] = max([0, *(json.loads(x).get("session") or 0 for x in LOG.read_text().splitlines())]) if LOG.exists() else 0   # a number is never used twice, so the log stays clear


def refuse(code, why, **what):
    note("/evidence/sessions.jsonl", refused=why, **what)
    raise No(code, why)


def digest(what):
    return hashlib.sha256(what if isinstance(what, bytes) else json.dumps(what, sort_keys=True).encode()).hexdigest()


def release(agent):
    """An agent starts only from a release that the pipeline has signed: this prompt, these tools, these limits and this policy. The prompt that was checked is the one that goes out."""
    folder, about = RELEASES / agent, state["agents"][agent]
    text, prompt = (folder / "release.json").read_bytes(), (folder / "prompt.txt").read_bytes()
    if not signed(text, (folder / "release.sig").read_text(), "/lab/release.pub"):
        raise No(409, f"the release of {agent} doesn't have the pipeline's signature")
    says = json.loads(text)
    if says["agent"] != agent:
        raise No(409, f"this release is for {says['agent']}, not for {agent}")
    for what, now in (("prompt", digest(prompt)), ("policy", digest(POLICY.read_bytes())), ("tools", about["tools"]), ("limits", about["limits"])):
        if says[what] != now:
            raise No(409, f"the {what} of {agent}: not what was signed with version {says['version']}")
    return says["version"], prompt.decode()


def follow(n):
    """A session, the one that gave it work, and so on up to the first."""
    chain, by = [], {s["n"]: s for s in state["sessions"]}
    while n in by:
        chain.append(by[n])
        n = by[n]["parent"]
    return chain


def alive(n):
    """A session counts for as long as nobody has stopped its agent, or one above it."""
    chain = follow(n) or refuse(404, "there was no such task", session=n)
    for one in chain:
        if stop := state["stopped"].get(one["agent"]):
            raise No(403, f"{stop['by']} has stopped {one['agent']}")
    own, first = chain[0], chain[-1]
    return {"session": n, **{k: own[k] for k in ("agent", "person", "tools", "ends", "given")}, "first": first["n"], "first agent": first["agent"]}


def begin(agent, person, task, tools=None, parent=None, given=(), ends=None):
    with turn:   # the lock is for the number and the entry. While a task waits for a sandbox, a stop has to get through
        about = state["agents"].get(agent)
        if not about:
            refuse(403, f"{agent} isn't registered, so it doesn't start", agent=agent, who=person)
        if stop := state["stopped"].get(agent):
            refuse(403, f"{stop['by']} has stopped {agent}: {stop['why']}", agent=agent, who=person)
        if not parent and person not in about["for"]:
            refuse(403, f"{agent} doesn't work for {person}", agent=agent, who=person)
        try:
            version, prompt = release(agent)
        except (No, OSError) as no:
            refuse(409, getattr(no, "why", "this agent has no release"), agent=agent, who=person)
        n = state["last"] = state["last"] + 1
        session = {"n": n, "agent": agent, "id": f"{agent}/{n}", "person": person, "tools": [t for t in about["tools"] if tools is None or t in tools], "parent": parent, "version": version,
                   "begun": stamp(), "ends": ends or time.time() + LASTS, "task": task[:20], "given": list(given), "sandbox": None}
        state["sessions"].append(session)
        keep(STATE, state)
    token, until = make_pass(KEY, kind="session", session=n, agent=agent, person=person, ends=session["ends"]), time.time() + 25
    try:
        while time.time() < until:
            for box in BOXES:   # a sandbox that has a task doesn't listen any more
                alive(n)   # somebody may have stopped the agent while this task waited
                try:
                    program_call(f"https://{box}:8443/", "POST", {"token": token, "id": session["id"], "ends": session["ends"], "task": task, "prompt": prompt}, wait=3)
                except (No, OSError):
                    continue
                with turn:
                    session["sandbox"] = box.split(".")[0]
                    note("/evidence/sessions.jsonl", session=n, agent=agent, who=person, sandbox=session["sandbox"], parent=parent)
                    keep(STATE, state)
                return {k: session[k] for k in ("n", "id", "person", "sandbox", "tools", "version")}
            time.sleep(0.5)
        raise No(503, "every sandbox is busy. Try again in a few seconds")
    finally:
        if not session["sandbox"]:
            with turn:
                state["sessions"].remove(session)
                keep(STATE, state)


def for_the_gateway(what, body):
    if "token" in body:
        says = read_pass(body["token"], PUB)
        if says.get("kind") != "session":
            raise No(401, "that isn't the token of a session")
        says = alive(says["session"])
    else:   # a call that a person has approved. The sandbox is long gone by then, so the gateway names the session, for as long as a request can wait
        says = alive(int(body["session"]))
        if time.time() - says["ends"] > 3600:
            raise No(401, "that task ended more than an hour ago")
    if what == "/alive":
        return says
    if what == "/exchange":   # as RFC 8693 has it: the person is the subject, and the agent is the actor
        if body["tool"] not in says["tools"] or state["tools"][body["tool"]]["server"] != body["server"]:
            refuse(403, f"{body['tool']} at {body['server']} isn't a tool of this session", session=says["session"], agent=says["agent"], who=says["person"])
        return {"token": make_pass(KEY, kind="tool", sub=says["person"], act={"sub": f"{says['agent']}/{says['session']}"}, aud=body["server"], scope=body["tool"], ends=time.time() + LASTS)}
    if what == "/delegate":
        wants = set(body["tools"])
        if more := sorted(wants - set(says["tools"])):
            refuse(403, f"{says['agent']} can't hand on what it hasn't got: {', '.join(more)}", agent=says["agent"], who=says["person"])
        # Its time ends with the time of the task. Only a person's yes gives it a time of its own
        return begin(body["agent"], says["person"], body["task"], tools=wants, parent=says["session"], given=body["task"] if body.get("asked") else (), ends=says["ends"] if "token" in body else None)
    raise No(404, "there is nothing here for you")


def answer(call):
    who, what, body = call.person, (call.method, call.path), call.body
    if what == ("GET", "/registry"):
        return {k: state[k] for k in ("agents", "tools", "stopped")}
    if what == ("GET", "/sessions"):
        return [s for s in state["sessions"] if who in (s["person"], OWNER, ARCHITECT, WATCH)][-20:]
    if what == ("POST", "/tasks"):   # the person comes from the certificate, and never from the agent
        return begin(body["agent"], "nobody" if who == "agent-watch.osa.test" else who, body["task"], given=body["task"])
    if who == GATE and call.method == "POST":
        return for_the_gateway(call.path, body)
    with turn:
        if what == ("POST", "/stop"):
            if who not in (OWNER, WATCH):
                refuse(403, "the owner and security operations stop an agent", who=who, agent=body["agent"])
            state["agents"][body["agent"]]
            state["stopped"][body["agent"]] = {"by": who, "why": body["why"], "since": stamp()}
            note("/evidence/sessions.jsonl", stopped=body["agent"], by=who, why=body["why"])
        elif what == ("POST", "/start"):
            if who != OWNER:
                refuse(403, "the owner lets an agent start again", who=who, agent=body["agent"])
            state["stopped"].pop(body["agent"], None)
            note("/evidence/sessions.jsonl", started=body["agent"], by=who, why=body["why"])
        elif what == ("POST", "/register"):
            if who != OWNER:
                refuse(403, "the owner registers an agent", who=who, agent=body["agent"])
            if strange := sorted(set(body["tools"]) - set(state["tools"])):
                raise No(400, f"nobody has approved {', '.join(strange)}")
            state["agents"][body["agent"]] = {"owner": who, "what": body["what"], "data": body["data"], "review": body["review"], "for": body["for"], "limits": {"calls": 30}, "tools": body["tools"]}
            note("/evidence/sessions.jsonl", registered=body["agent"], by=who)
        elif what == ("POST", "/approve-tool"):
            if who != ARCHITECT:
                refuse(403, "the security architect approves a tool", who=who, tool=body["tool"])
            if not body["number"] or not digest(body["definition"]).startswith(body["number"]):
                raise No(409, "the text has changed since you compared it. Compare it again")
            state["tools"][body["tool"]].update(sha256=digest(body["definition"]), approved=f"{who}, {stamp()}", definition=body["definition"])
            note("/evidence/sessions.jsonl", approved=body["tool"], by=who, sha256=digest(body["definition"]))
        else:
            raise No(404, "there is nothing here for you")
        keep(STATE, state)
        return {"done": True}


threading.Thread(target=still_connected, daemon=True).start()
print("sessions is ready", flush=True)
serve(answer)
