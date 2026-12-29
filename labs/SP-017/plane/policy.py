"""The policy manager. The rules are text in network/rules on the code server, and go live from its main branch after a second person's approval.

It says on each pull request what keeps the rules from going live, signs what was approved, and sends it to the firewall. Each lab day it compares what is
live with what was approved, tells an owner a week before a rule ends, and takes the rule away on the day.
"""

import base64
import datetime
import json
import os
import subprocess
import threading
import time
from pathlib import Path

import rules
from common import No, keep, keep_fresh, note, program_call, serve, stamp

REPO, RECORDS = "https://code.osa.test:8443/api/v1/repos/network/rules", "https://flow-records.osa.test:8443/records"
DAY, STATE, LOG = float(os.environ.get("DAY", "10")), Path("/state/policy.json"), "/evidence/policy.jsonl"
WALL, WALLS = "https://zone-firewall.osa.test:8445", Path("/walls")   # a lab with a second firewall puts its address in a file here
state = json.loads(STATE.read_text()) if STATE.exists() else {"main": None, "tried": [], "serial": 0, "sets": [], "told": [], "gone": []}
turn = threading.RLock()


def walls():
    return [WALL] + [file.read_text().strip() for file in sorted(WALLS.glob("*"))]


def text_of(path, commit):
    return json.loads(base64.b64decode(program_call(f"{REPO}/contents/{path}?ref={commit}")["content"]))


def files_at(commit):
    zones = {f["name"].removesuffix(".json"): text_of(f["path"], commit) for f in program_call(f"{REPO}/contents/zones?ref={commit}") if f["name"].endswith(".json")}
    return text_of("plan.json", commit), zones


def all_rules(zones):
    return [r for z in zones.values() for r in z.get("rules", [])]


def check(commit):
    try:
        plan, zones = files_at(commit)
        taken = [f"{r['id']} was rolled back, and is still in these files. Merge the pull request that takes it out first" for r in all_rules(zones) if r in state.get("rolled back", [])]
        return plan, zones, rules.wrong(plan, zones) + taken
    except (No, KeyError, TypeError, ValueError, AttributeError) as error:
        return None, None, [f"these files can't be read: {type(error).__name__} {str(error)[:120]}"]


def say(commit, found):
    program_call(f"{REPO}/statuses/{commit}", "POST", {"context": "policy", "state": "failure" if found else "success", "description": ("; ".join(found) or "every rule has an owner, a reason, one source, one target, one port and an end date")[:240]})


def send(new):
    raw = json.dumps(new, sort_keys=True).encode()
    signature = base64.b64encode(subprocess.run(["openssl", "dgst", "-sha384", "-sign", "/keys/policy.key"], input=raw, capture_output=True, check=True).stdout).decode()
    keep(Path("/evidence/approved.json"), new)   # for whoever tests the network against its register
    Path("/evidence/approved.sig").write_text(signature)
    for wall in walls():
        program_call(f"{wall}/rules", "POST", raw, {"X-Signature": signature})


def publish(plan, zones, commit, why, who=None):
    """Every change gets the next number, a rollback as well, so the firewall can refuse an old set."""
    began = time.time()
    new = {"serial": state["serial"] + 1, "commit": commit, "made": stamp(), "plan": plan, "zones": zones}
    send(new)
    state["serial"] = new["serial"]
    state["sets"] = [*state["sets"], new][-10:]
    keep(STATE, state)
    note(LOG, did="live", serial=new["serial"], commit=commit, why=why, who=who, seconds=round(time.time() - began, 2))
    return new


def follow():
    """Pull requests are checked, and the main branch goes live."""
    for pull in program_call(f"{REPO}/pulls?state=open") if state["main"] else []:
        if (commit := pull["head"]["sha"]) not in state["tried"]:
            *_, found = check(commit)
            say(commit, found)
            note(LOG, did="checked", pull=pull["number"], by=pull["user"]["login"], wrong=found)
            state["tried"] = [*state["tried"], commit][-100:]
    commit = program_call(f"{REPO}/branches/main")["commit"]["id"]
    if commit != state["main"]:
        plan, zones, found = check(commit)
        if found:
            note(LOG, did="not live", commit=commit[:10], wrong=found)
        else:
            publish(plan, zones, commit[:10], "approved on the main branch")
            state["rolled back"] = []
        state["main"] = commit
        if found:
            print(f"not live: {found}", flush=True)


def each_day():
    """A day in the lab is a few seconds long, and an end date is a real time."""
    if not state["sets"]:
        return
    live, now = state["sets"][-1], datetime.datetime.now(datetime.timezone.utc)
    for zone in live["zones"].values():
        for rule in zone.get("rules", []):
            left, key = (rules.when(rule["ends"]) - now).total_seconds() / DAY, f"{rule['id']} {rule['ends']}"
            if 0 < left <= 7 and key not in state["told"]:
                state["told"] = [*state["told"], key][-200:]
                note("/evidence/notices.jsonl", to=rule["owner"], rule=rule["id"], says=f"This rule ends on {rule['ends']}. Ask for a new date if the connection is still needed", reason=rule["reason"])
            if left <= 0 and key not in state["gone"]:
                state["gone"] = [*state["gone"], key][-200:]
                for wall in walls():
                    program_call(f"{wall}/again", "POST", {})
                note("/evidence/notices.jsonl", to=rule["owner"], rule=rule["id"], says="This rule has ended, and its connection is closed", reason=rule["reason"])
    for wall in walls():
        found = program_call(f"{wall}/live")
        if found["serial"] != live["serial"]:
            send(live)   # a firewall that joined later, or missed the last set
        elif not found["as approved"]:
            program_call(RECORDS, "POST", [{"time": stamp(), "event": "The live rules differ from the approved ones", "firewall": wall[8:].split(".")[0], "only live": found["only live"], "only approved": found["only approved"]}])
            note(LOG, did="compared", firewall=wall, differs=True, only_live=found["only live"], only_approved=found["only approved"])


def answer(call):
    who = call.person
    if not who:
        raise No(403, "the policy manager talks to people. The firewall takes its rules from here")
    if (call.method, call.path) == ("GET", "/rules"):
        now = datetime.datetime.now(datetime.timezone.utc)
        return [{"rule": r["id"], "from": r["from"], "to": r["to"], "port": r["port"], "over": r.get("over", "tcp"), "owner": r["owner"], "reason": r["reason"], "ends": r["ends"], "days left": max(0, (rules.when(r["ends"]) - now).days)}
                for z in (state["sets"][-1]["zones"] if state["sets"] else {}).values() for r in z["rules"]]
    if (call.method, call.path) == ("GET", "/plan"):
        return state["sets"][-1]["plan"]["machines"]
    if (call.method, call.path) == ("GET", "/zones"):
        return {name: {k: v for k, v in z.items() if k != "rules"} | {"rules": len(z["rules"])} for name, z in state["sets"][-1]["zones"].items()}
    if call.path == "/questions" and call.method == "GET":
        return state.get("questions", [])
    if call.path == "/questions" and call.method == "POST":
        if who not in ("noor", "nils"):
            raise No(403, f"{who} doesn't ask about the network's connections")
        rules.when(call.body["until"])   # a question without a date is refused
        with turn:
            state["questions"] = [*state.get("questions", []), {**{k: call.body[k] for k in ("from", "to", "port", "until", "question")}, "by": who}]
            keep(STATE, state)
        return state["questions"][-1]
    if (call.method, call.path) == ("GET", "/notices"):
        file = Path("/evidence/notices.jsonl")
        return [n for n in map(json.loads, file.read_text().splitlines() if file.exists() else []) if n["to"] == who][-10:]
    if call.path in ("/rollback", "/again") and call.method == "POST":
        if who not in ("noor", "nils"):
            raise No(403, f"{who} doesn't change the network's rules")
        with turn:
            if call.path == "/again":
                for wall in walls():
                    program_call(f"{wall}/again", "POST", {})
                note(LOG, did="loaded again", who=who)
                return {"live": state["serial"]}
            before = next((s for s in reversed(state["sets"][:-1]) if s["commit"] != state["sets"][-1]["commit"]), None)
            if not before:
                raise No(409, "there are no older rules to go back to")
            began, kept = time.time(), all_rules(before["zones"])
            # Until the main branch has caught up, nothing with these rules in it goes live, so the next change can't bring them back
            state["rolled back"] = [r for r in all_rules(state["sets"][-1]["zones"]) if r not in kept]
            new = publish(before["plan"], before["zones"], before["commit"], call.body.get("why") or "rolled back", who)
            return {"live": new["serial"], "back to": before["commit"], "seconds": round(time.time() - began, 2), "taken away": [r["id"] for r in state["rolled back"]], "zones": before["zones"]}
    raise No(404, "nothing here answers to that")


def rounds():
    last, ready = 0, False
    while True:
        try:
            with turn:
                follow()
                if not ready and state["sets"] and all(program_call(f"{wall}/live")["serial"] == state["serial"] for wall in walls()):
                    ready = True
                    print("policy is ready", flush=True)
                if time.time() - last >= DAY:
                    last = time.time()
                    each_day()
                keep(STATE, state)
        except (OSError, No, KeyError, ValueError) as error:
            print("error:", type(error).__name__, str(error)[:200], flush=True)
        time.sleep(2)


keep_fresh()
threading.Thread(target=rounds, daemon=True).start()
serve(answer)
