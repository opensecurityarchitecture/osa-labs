"""
The decision point. It answers one question from one caller: may this person, on this computer, do this in this application (AuthZEN Authorization API 1.0)? A yes comes
with a signed grant. It takes its policy from the code server, once a second person has approved it and its tests pass here too, and it knows the computers' health from
device management. When that changes for the worse, it ends the sessions. The key that signs grants is on this machine, so code that nobody has approved never runs here.
"""

import base64
import importlib.util
import json
import os
import secrets
import subprocess
import sys
import threading
import time
from pathlib import Path

from common import No, keep, keep_fresh, program_call, serve
from keycloak import signed
from zero import COMPLIANCE, DECIDES, REPORT, Tell, new_key, sealed

REPO, STATE, KEY = "https://code.osa.test:8443/api/v1/repos/access/policy", Path("/state/decide.json"), "/state/grants.pem"
GATEWAY, REVOKE = "https://access-gateway.osa.test:8444", "https://signin-config.osa.test:8443/revoke"
FOLLOW = ("access-gateway", "plans", "office-apps", "plans-data")   # who may read the keys and the lists
FILES = ("policy.json", "rules.py", "tests.py")
state = json.loads(STATE.read_text()) if STATE.exists() else {"main": None, "live": None, "tried": [], "devices": {}, "heard": 0}
turn, tell, live = threading.RLock(), Tell("/evidence/decision-point.jsonl"), {}
mine = new_key(KEY)
mine = {**{k: mine[k] for k in ("kty", "crv", "x", "y")}, "kid": mine["x"][:16]}
console = json.loads(Path("/lab/device-health.json").read_text())   # the public key of device management


def held(commit):
    """The three files of one commit."""
    return {name: base64.b64decode(program_call(f"{REPO}/contents/{name}?ref={commit}")["content"]) for name in FILES}


def folder(name, files):
    here = Path("/state/policy", name)
    here.mkdir(parents=True, exist_ok=True)
    for file, text in files.items():
        (here / file).write_bytes(text)
    return here


def wrong(here):
    """What keeps a policy from going live: its own tests, on this machine and with this machine's Python."""
    got = subprocess.run([sys.executable, "-B", "tests.py"], cwd=here, capture_output=True, text=True, timeout=60, env={"PATH": os.environ["PATH"]})
    return [x.split(" ")[1] for x in got.stderr.splitlines() if x.startswith(("FAIL:", "ERROR:"))] or ([] if got.returncode == 0 else ["the tests don't start"])


def second_person(commit):
    """Who asked for this commit, and who else approved it."""
    try:
        pull = program_call(f"{REPO}/commits/{commit}/pull")
    except No:
        made = program_call(f"{REPO}/git/commits/{commit}")
        author = (made.get("author") or {}).get("login") or made["commit"]["author"]["name"]
        return {"asked by": author, "approved by": []}, author == "setup"
    said = {r["user"]["login"] for r in program_call(f"{REPO}/pulls/{pull['number']}/reviews") if r["state"] == "APPROVED"} - {pull["user"]["login"]}
    return {"pull": pull["number"], "asked by": pull["user"]["login"], "approved by": sorted(said)}, bool(said)


def load(commit):
    here = Path("/state/policy", commit)
    spec = importlib.util.spec_from_file_location("rules", here / "rules.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    live.update(policy=json.loads((here / "policy.json").read_text()), evaluate=module.evaluate, commit=commit)


def follow():
    for pull in program_call(f"{REPO}/pulls?state=open") if state["live"] else []:
        if (commit := pull["head"]["sha"]) not in state["tried"]:
            new, now = held(commit), {name: Path("/state/policy", state["live"], name).read_bytes() for name in FILES}
            found = wrong(folder("proposed", {**now, "policy.json": new["policy.json"]}))   # the proposed lists under the approved rules and the approved tests
            code = [name for name in FILES[1:] if new[name] != now[name]]
            said = "fails the approved tests: " + ", ".join(found) if found else "passes the approved tests" + (f". It also changes {' and '.join(code)}, which nobody has run here: read them" if code else "")
            program_call(f"{REPO}/statuses/{commit}", "POST", {"context": "decision point", "state": "failure" if found else "success", "description": said[:250]})
            state["tried"] = [*state["tried"], commit][-50:]
    commit = program_call(f"{REPO}/branches/main")["commit"]["id"]
    if commit == state["main"]:
        return
    who, enough = second_person(commit)
    found = wrong(folder(commit, held(commit))) if enough else ["nobody else approved it"]
    if found:
        tell(event="policy refused", policy=commit[:10], wrong=found, **who)
    else:
        with turn:
            load(commit)
            state["live"] = commit
        tell(event="policy live", policy=commit[:10], **who)
        reach(f"{GATEWAY}/ask-again", {"why": "the policy changed"})
    state["main"] = commit


def rounds():
    ready = False
    while True:
        try:
            follow()
            with turn:
                keep(STATE, state)
            if state["live"] and not ready:
                ready = True
                print("decision-point is ready", flush=True)
        except (OSError, No, KeyError, ValueError, TypeError, subprocess.SubprocessError) as error:   # the approved policy stays in force
            print("error:", type(error).__name__, str(error)[:200], flush=True)
        time.sleep(3)


def reach(url, body):
    """Tries for a minute, on a line of its own, so that nothing waits for it."""
    def work():
        for _ in range(20):
            try:
                return program_call(url, "POST", body)
            except (OSError, No) as error:
                last = f"{type(error).__name__} {error}"[:120]
                time.sleep(3)
        return tell(event="not reached", at=url, why=last)
    threading.Thread(target=work, daemon=True).start()


def decide(call):
    if call.program != "access-gateway":
        raise No(403, "the gateway asks, and nobody else")
    question = call.body
    try:
        who, app, action, seen = question["subject"]["id"], question["resource"]["id"], question["action"]["name"], question.get("context", {}).get("device") or {}
    except (KeyError, TypeError):
        raise No(400, "a question names a subject, an action and a resource") from None
    with turn:
        got, ident = live["evaluate"](live["policy"], question, state["devices"], time.time()), secrets.token_hex(12)
        report = (state["devices"].get(seen.get("id")) or {})
    context = {**got["context"], "id": ident, "policy": live["commit"][:10]}
    if got["decision"]:
        now = int(time.time())
        said = {"iss": DECIDES, "aud": app, "sub": who, "action": action, "device": seen["id"], "serial": seen["serial"], "holds": context["holds"], "iat": now, "exp": now + context["seconds"], "jti": ident}
        context["grant"] = signed(said, KEY, {"typ": "grant+jwt", "kid": mine["kid"]})
    tell(event="decision", id=ident, decision=got["decision"], who=who, app=app, action=action, device=seen.get("id"), address=question.get("context", {}).get("address"), policy=live["commit"][:10],
         signals={"method": question["subject"].get("properties", {}).get("method"), "risk": report.get("risk"), "report": report.get("report")}, why=context["reason"])
    return 200, {"decision": got["decision"], "context": context}, {"X-Request-ID": call.headers["X-Request-ID"]} if call.headers.get("X-Request-ID") else {}


def healthy(held):
    """What the last report says, without its time."""
    return {k: v for k, v in (held.get("report") or {}).items() if k != "at"}


def heard(call):
    """An event from device management, signed there (a security event token, RFC 8417)."""
    if call.program != "device-health":
        raise No(403, "these events come from device management alone")
    said = sealed(call.body["event"], "secevent+jwt", [console])
    with turn:
        if said["aud"] != DECIDES or not time.time() - 60 < said["iat"] < time.time() + 10 or said["seq"] <= state["heard"]:
            raise No(400, "this event is for somebody else, too old, or was here before")
        state["heard"] = said["seq"]
        device, now = said["sub_id"]["id"], said["events"]
        held = state["devices"].setdefault(device, {})
        before = held.get("risk"), held.get("lost"), healthy(held)
        held.update(now.get(REPORT, {}))
        keep(STATE, state)
    if changed := now.get(COMPLIANCE):
        tell(event="device changed", device=device, was=changed["previous_status"], now=changed["current_status"], why=changed["reason_admin"])
    if (held.get("risk") == "high" and before[0] != "high") or (held.get("lost") and not before[1]):
        reach(f"{GATEWAY}/end", {"device": device, "why": "the computer is infected" if held.get("risk") == "high" else "the computer is lost"})
        reach(REVOKE, {"who": held["owner"]})
    elif before[0] != held.get("risk") or before[2] != healthy(held):
        reach(f"{GATEWAY}/ask-again", {"device": device, "why": "the risk on this computer changed" if before[0] != held.get("risk") else "the health of this computer changed"})
    return {"heard": said["jti"]}


def answer(call):
    if (call.method, call.path) == ("POST", "/access/v1/evaluation"):
        return decide(call)
    if (call.method, call.path) == ("POST", "/events"):
        return heard(call)
    if (call.method, call.path) == ("GET", "/settings") and call.program in FOLLOW:
        with turn:
            return {"keys": [mine], "lost": sorted(d["serial"] for d in state["devices"].values() if d.get("lost")), "emergency": live["policy"]["emergency"], "policy": live["commit"][:10]}
    if (call.method, call.path) == ("GET", "/heard") and call.program == "device-health":
        return {"heard": state["heard"]}
    if (call.method, call.path) == ("GET", "/.well-known/authzen-configuration"):
        return {"policy_decision_point": DECIDES, "access_evaluation_endpoint": f"{DECIDES}/access/v1/evaluation"}
    raise No(403 if call.path == "/settings" else 404, "nothing here answers to that")


if __name__ == "__main__":
    keep_fresh()
    if state["live"]:
        load(state["live"])
    threading.Thread(target=rounds, daemon=True).start()
    while not live:
        time.sleep(0.5)
    serve(answer, callers="/lab/identity-root.pem", known=None)
