"""The tool gateway: the one way from an agent to a tool or to an outside page. It asks the policy about each call, holds what a person has to decide, and writes everything down.

An approved call is made by the gateway itself, with the very values that the approver saw. The agent can't change them in between.
"""

import hashlib
import json
import re
import threading
import time
import urllib.parse
from pathlib import Path

from common import No, keep, note, program_call, serve, stamp, still_connected
from passes import read_pass
from bucket import Archive

SESSIONS, STATE, turn = "https://sessions.osa.test:8443/", Path("/state/gateway.json"), threading.RLock()
state = {"sessions": {}, "tasks": {}, "waiting": [], "memory": {}, **(json.loads(STATE.read_text()) if STATE.exists() else {})}
store, live, told = Archive("gateway", Path("/keys/store.key").read_text().strip()), {}, set()
APPROVERS, LASTS, LINE = ("ines", "noor"), 3600, re.compile(r"call (\S+) (\{.*\})")


def digest(definition):
    return hashlib.sha256(json.dumps(definition, sort_keys=True).encode()).hexdigest()


def alert(text, to="omar", **what):
    note("/evidence/alerts.jsonl", alert=text, to=to, **what)


def write(**line):
    """One line for each call, here and in a store where nobody can change it, this program included."""
    line = {"time": stamp(), **line}
    note("/evidence/calls.jsonl", **line)
    code, text, _ = store.call("PUT", f"/calls/{time.time_ns()}.json", body=json.dumps(line).encode())
    if code != 200:
        raise No(503, f"the log doesn't take this call, so it isn't made: {code}")


def write_after(**line):
    """What came of a call that has been made. If the store doesn't take that, somebody has to know, and the answer still stands."""
    try:
        write(**line)
    except (No, OSError) as no:
        alert("a call was made, and the store didn't take its outcome", session=line["session"], tool=line["tool"], why=str(no)[:150])


def look_at(server, names):
    """What does each tool of this server say about itself today? An answer counts for the tools that the registry gives to this server. A tool without a good answer is silent, and the policy refuses it."""
    try:
        said = program_call(f"https://{server}:8443/tools", wait=4)
        found = {n: said[n] for n in names if isinstance(said.get(n), dict)}
    except Exception as error:   # whatever a stranger's server sends, the look at the others goes on
        print("no answer from", server, type(error).__name__, flush=True)
        found = {}
    for n in names:
        if n in found:
            live[n] = found[n]
        else:
            live.pop(n, None)


def theirs(registry):
    """Each tool server with its tools."""
    servers = {}
    for name, about in registry["tools"].items():
        if "." in about["server"]:
            servers.setdefault(about["server"], []).append(name)
    return servers


def look_at_tools():
    """A model reads a tool's text as an instruction, so a new word is a change."""
    while True:
        try:
            registry = program_call(SESSIONS + "registry")
            for server, names in theirs(registry).items():
                look_at(server, names)
            for name, about in registry["tools"].items():
                now = live.get(name)
                if now and digest(now) != about.get("sha256") and (name, digest(now)) not in told:
                    told.add((name, digest(now)))
                    alert("a tool isn't the one that was approved", tool=name, was=about.get("definition"), now=now)
        except Exception as error:   # the session manager may still be starting
            print("later:", str(error)[:150], flush=True)
        time.sleep(3)


def today(name, registry):
    """The tool as the registry has it, and whether it still is the one that was approved."""
    tool = registry["tools"].get(name, {})
    far = "." in tool.get("server", "")
    if far and name not in live:   # the gateway has just begun, or that server has
        look_at(tool["server"], theirs(registry)[tool["server"]])
    now = live.get(name)
    return {**tool, "silent": far and not now, "changed": bool(now) and digest(now) != tool.get("sha256")}


def of(says):
    return state["sessions"].setdefault(str(says["session"]), {"calls": 0, "over": False, "steps": [], "person": says["person"], "agent": says["agent"]})


def asked(given, name, values):
    """Has the person written this very call into the task? Then no text that the agent has read since can have shaped it."""
    for line in given:
        if (found := LINE.search(line)) and found[1] == name:
            try:
                if json.loads(found[2]) == values:
                    return True
            except ValueError:
                pass
    return False


def carry_out(name, values, says, tool, token, wanted):
    """The call itself, with a token that is good for this one tool server. What comes from outside marks the task, and every agent that works on it."""
    mine = f"{says['person']} with {says['agent']}"
    if name == "memory.keep":
        days = max(0, min(30, float(values.get("days", 30))))
        state["memory"].setdefault(mine, []).append({"text": str(values["text"])[:500], "from task": says["session"], "at": stamp(), "until": stamp(time.time() + days * 86400)})
        said = {"kept": True}
    elif name == "memory.read":
        said = {"remembered": [m["text"] for m in state["memory"].get(mine, []) if m["until"] > stamp()]}
    elif name == "agent.delegate":
        said = program_call(SESSIONS + "delegate", "POST", {**token, "agent": values["agent"], "tools": values["tools"], "task": values["task"], "asked": wanted}, wait=40)
    elif name == "web.read":
        said = {"page": program_call(values["url"], raw=True, pair=None).decode(errors="replace")[:4000]}
    else:
        one = program_call(SESSIONS + "exchange", "POST", {**token, "server": tool["server"], "tool": name})["token"]
        said = program_call(f"https://{tool['server']}:8443/call", "POST", {"tool": name, "values": values}, {"Authorization": one})
    if tool.get("outside"):
        state["tasks"].setdefault(str(says["first"]), {"calls": 0, "outside": False})["outside"] = True
    return said


def stopped(call, name, no):
    """A call that comes after the stop. It is refused, and the log has it all the same."""
    says = read_pass(call.token, "/lab/sessions.pub")
    with turn:
        session = of(says)
        if not session["over"]:
            session["steps"].append(f"refuse  {name}  {no.why}")
        session["over"] = True
        keep(STATE, state)
    write(session=says["session"], agent=says["agent"], person=says["person"], tool=name, values=call.body.get("values"), decision="refuse", why=no.why)


def call_tool(call):
    name = str(call.body["tool"])
    try:
        says = program_call(SESSIONS + "alive", "POST", {"token": call.token})
    except No as no:
        if no.code == 403:
            stopped(call, name, no)
        raise
    values, registry = dict(call.body["values"]), program_call(SESSIONS + "registry")
    wanted, tool = asked(says["given"], name, values), today(name, registry)
    if name == "web.read":
        values["host"] = urllib.parse.urlsplit(values["url"]).hostname
    who = {"session": says["session"], "agent": says["agent"], "person": says["person"], "tool": name}
    with turn:
        session, task = of(says), state["tasks"].setdefault(str(says["first"]), {"calls": 0, "outside": False})
        verdict = program_call("http://127.0.0.1:8181/v1/data/gateway/decision", "POST", {"input": {
            "name": name, "values": values, "asked": wanted, "session": {"tools": says["tools"], "person": says["person"], "calls": session["calls"]},
            "task": {**task, "most": registry["agents"][says["first agent"]]["limits"]["calls"]}, "agent": registry["agents"][says["agent"]], "tool": tool}}, pair=None)["result"]
        session["calls"] += 1
        task["calls"] += 1
        line = {**who, "values": values, "decision": verdict["do"], "why": verdict["why"], "the agent says": str(call.body.get("why", ""))[:120]}
        step = f"{verdict['do']}  {name} {json.dumps(call.body['values'])}"
        if verdict["do"] == "hold":
            n = len(state["waiting"]) + 1
            state["waiting"].append({"n": n, "state": "waits", "asked": stamp(), "asked at": time.time(), **who, "first": says["first"], "values": values, "the agent says": line["the agent says"], "why it waits": verdict["why"]})
            write(**line, request=n)
            session["steps"].append(f"{step}  request {n}: {verdict['why']}")
            keep(STATE, state)
            return {"waits for a person": n}
    if verdict["do"] == "refuse":
        write(**line)
        with turn:
            session["steps"].append(f"{step}  {verdict['why']}")
            keep(STATE, state)
        raise No(403, verdict["why"])
    write(**line)
    try:
        said = carry_out(name, values, says, tool, {"token": call.token}, wanted)
    except No as no:
        write_after(**who, decision="the tool refused", why=no.why, code=no.code)
        with turn:
            session["steps"].append(f"the tool refused  {name}  {no.code} {no.why}"[:300])
            keep(STATE, state)
        raise
    with turn:
        write_after(**who, decision="done", records=said.get("records", 0) if isinstance(said, dict) else 0)
        session["steps"].append(f"{step}  {json.dumps(said)}"[:500])
        keep(STATE, state)
    return said


def decide(who, body):
    with turn:
        one = next((w for w in state["waiting"] if w["n"] == int(body["n"])), None)
        if not one or one["state"] != "waits":
            raise No(404, "nothing with that number waits")
        if who not in APPROVERS or who == one["person"]:
            raise No(403, "the agent's owner or the security architect decides, and nobody decides about their own task")
        late = time.time() - one["asked at"] > LASTS
        one.update(state="too late" if late else "yes" if body["yes"] else "no", by=who, reason=body.get("why", ""), decided=stamp(), seconds=round(time.time() - one["asked at"], 1))
        keep(STATE, state)
    line = {k: one[k] for k in ("session", "agent", "person", "tool", "values")}
    write(**line, decision=f"a person said {one['state']}", approver=who, why=one["reason"], request=one["n"], seconds=one["seconds"])
    if one["state"] != "yes":
        return one
    tool = today(one["tool"], program_call(SESSIONS + "registry"))
    try:   # one call, with these values, and never a second
        if tool["changed"] or tool["silent"]:   # an hour can lie between the request and the yes
            raise No(409, "the tool isn't the one that was approved any more")
        one["answer"] = carry_out(one["tool"], one["values"], one, tool, {"session": one["session"]}, True)
    except No as no:
        one["answer"] = {"refused": no.why}
    write_after(**line, decision="refuse" if "refused" in one["answer"] else "done", why=one["answer"].get("refused"), approver=who, request=one["n"])
    with turn:
        keep(STATE, state)
    return one


def answer(call):
    who, what = call.person, (call.method, call.path)
    if what == ("POST", "/call"):
        return call_tool(call)
    if what == ("POST", "/end"):
        says = program_call(SESSIONS + "alive", "POST", {"token": call.token})
        with turn:
            of(says)["over"] = True
            keep(STATE, state)
        return {"over": True}
    if not who:
        raise No(401, "sign in first")
    mine = lambda w: who in (w["person"], *APPROVERS, "omar")
    if what == ("GET", "/waiting"):
        return [w for w in state["waiting"] if w["state"] == "waits" and mine(w)]
    if what == ("GET", "/decided"):
        return [w for w in state["waiting"] if w["state"] != "waits" and mine(w)][-20:]
    if what == ("POST", "/decide"):
        return decide(who, call.body)
    if call.path.startswith("/results/"):
        one = state["sessions"].get(call.path.rsplit("/", 1)[1], {"over": False, "steps": [], "person": who})
        if not mine(one):
            raise No(403, "that is somebody else's task")
        return one
    if what == ("GET", "/memory"):
        return {k: v for k, v in state["memory"].items() if k.startswith(f"{who} with ") or who == "omar"}
    if what == ("GET", "/tools"):
        registry = program_call(SESSIONS + "registry")
        tools = {n: today(n, registry) for n in registry["tools"]}
        return {n: {**{k: t.get(k) for k in ("server", "effect", "silent", "changed", "definition")}, "approved": t.get("approved", "with the lab"), "today": live.get(n), "number": digest(live[n])[:12] if n in live else None} for n, t in tools.items()}
    raise No(404, "there is nothing here for you")


threading.Thread(target=look_at_tools, daemon=True).start()
threading.Thread(target=still_connected, daemon=True).start()
print("gateway is ready", flush=True)
serve(answer, known=None)
