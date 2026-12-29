"""
Keeps the gateway and the service on the contract that two people approved. It reads the contract from the code server, looks it over, and hands it to both. Every few
seconds it asks both what they hold, and a difference is put right with an alert. The gateway stands in the DMZ, so it has no way to the code server itself.
"""

import base64
import json
import threading
import time
from pathlib import Path

from common import No, keep, keep_fresh, note, program_call, serve

REPO, LOG, ALERTS, STATE = "https://code.osa.test:8443/api/v1/repos/apis/orders", "/evidence/contract.jsonl", "/evidence/alerts.jsonl", Path("/state/config.json")
HOLDERS = {"the gateway": "https://api.osa.test:8444/contract", "the service": "https://orders-api.osa.test:8443/contract"}
state = json.loads(STATE.read_text()) if STATE.exists() else {"main": None, "live": None, "tried": [], "had": []}


def operations(contract):
    return {one["operationId"]: (path, method, one) for path, says in contract["paths"].items() for method, one in says.items() if isinstance(one, dict)}


def wrong(contract):
    """What keeps a contract from going live. The build has tried every refusal, and this is a second look at the register's side of it."""
    api, out = contract["x-api"], []
    out += [f"the register needs {k}" for k in ("owner", "data", "callers", "retires", "audience", "quota") if not api.get(k)]
    if api.get("retires", "") <= time.strftime("%Y-%m-%d", time.gmtime()):
        out.append("this version is past its retirement date")
    for path, says in contract["paths"].items():
        for method, one in says.items():
            if method == "parameters":
                continue
            rule = one.get("x-rule", {})
            if not one.get("operationId") or not (one.get("security") or [{}])[0].get("token"):
                out.append(f"{method} {path} is open to everybody")
            if not rule.get("roles") and not rule.get("clients"):
                out.append(f"{method} {path} names nobody who may use it")
            if "customer" in rule.get("roles", []) and rule.get("record") not in ("own", "none"):
                out.append(f"{method} {path} gives a customer everybody's records")
            if unknown := set(rule.get("clients", [])) - set(api.get("callers") or []):
                out.append(f"{method} {path} is for {', '.join(sorted(unknown))}, and the register doesn't know that caller")
    return out


def read(commit):
    return json.loads(base64.b64decode(program_call(f"{REPO}/contents/openapi.json?ref={commit}")["content"]))


def pull_of(commit):
    try:
        pull = program_call(f"{REPO}/commits/{commit}/pull")
        said = program_call(f"{REPO}/pulls/{pull['number']}/reviews")
        return {"pull": pull["number"], "asked by": pull["user"]["login"], "approved by": sorted({r["user"]["login"] for r in said if r["state"] == "APPROVED"})}
    except No:
        return {"pull": None, "asked by": "the setup", "approved by": []}


def follow():
    for pull in program_call(f"{REPO}/pulls?state=open") if state["main"] else []:
        if (commit := pull["head"]["sha"]) not in state["tried"]:
            try:
                found = wrong(read(commit))
            except (No, KeyError, TypeError, ValueError, AttributeError) as error:
                found = [f"this contract can't be read: {type(error).__name__}"]
            program_call(f"{REPO}/statuses/{commit}", "POST", {"context": "register", "state": "failure" if found else "success", "description": ("; ".join(found) or "an owner, callers, an end date and a rule for each operation")[:250]})
            note(LOG, did="checked", pull=pull["number"], by=pull["user"]["login"], wrong=found)
            state["tried"] = [*state["tried"], commit][-100:]
    commit = program_call(f"{REPO}/branches/main")["commit"]["id"]
    if commit != state["main"]:
        contract = read(commit)
        if found := wrong(contract):
            note(LOG, did="not live", commit=commit[:10], wrong=found)
        else:
            if contract != state["live"]:
                state["had"] = []   # both are about to change, and that is no surprise
            state["live"] = contract
            note(LOG, did="approved", commit=commit[:10], operations=sorted(operations(contract)), **pull_of(commit))
        state["main"] = commit


def hand_over():
    for who, where in HOLDERS.items() if state["live"] else ():
        try:
            if program_call(where) != state["live"]:
                program_call(where, "POST", state["live"])
                note(LOG, did="handed over", to=who)
                if who in state["had"]:
                    note(ALERTS, alert=f"{who} had a contract that nobody approved, and was put back", case="omar")
            if who not in state["had"]:
                state["had"].append(who)
        except (OSError, No) as error:
            print(f"{who} doesn't answer:", type(error).__name__, str(error)[:120], flush=True)


def rounds():
    ready = False
    while True:
        try:
            follow()
            hand_over()
            keep(STATE, state)
            if len(state["had"]) == len(HOLDERS) and not ready:
                ready = True
                print("api-config is ready", flush=True)
        except (OSError, No, KeyError, ValueError, TypeError) as error:   # the next round comes, and both go on with what they have
            print("error:", type(error).__name__, str(error)[:200], flush=True)
        time.sleep(3)


def answer(call):
    """For people on the inside: what is approved, and what the gateway has at this moment."""
    if call.path == "/routes" and call.person:
        have, want = operations(program_call(HOLDERS["the gateway"])), operations(state["live"])
        api = state["live"]["x-api"]
        return {"owner": api["owner"], "data": api["data"], "callers": api["callers"], "ends": api["retires"], "version before": api["before"],
                "operations": {n: {"call": f"{m.upper()} {state['live']['servers'][0]['url']}{p}", "for": one["x-rule"].get("roles") or one["x-rule"]["clients"], "record": one["x-rule"]["record"]} for n, (p, m, one) in want.items()},
                "at the gateway and not in the register": sorted(set(have) - set(want)), "in the register and not at the gateway": sorted(set(want) - set(have))}
    raise No(404, "nothing here answers to that")


if __name__ == "__main__":
    keep_fresh()
    threading.Thread(target=rounds, daemon=True).start()
    serve(answer, callers="/lab/trust.pem")
