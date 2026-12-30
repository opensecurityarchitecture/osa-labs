"""
The patch service. It fetches an update from its maker, keeps it only with the maker's signature, and sends it out in stages: the test systems, one real one, and then the rest.
Each stage waits until every system in it runs the new version and is well. The first that isn't stops the rollout, and that stage goes back to the version before.
"""

import hashlib
import json
import re
import subprocess
import threading
import time
from pathlib import Path

from common import No, keep, keep_fresh, note, program_call, serve, stamp

STATE, STORE, LOG, MAKER, FINDINGS = Path("/state/patch.json"), Path("/state/store"), "/evidence/rollouts.jsonl", "https://maker.labs.test:8443/", "https://findings.osa.test:8443/"
RINGS = {name: about["ring"] for name, about in json.loads(Path("/estate.json").read_text()).items() if about["ring"]}
STAGES, WAIT, SOAK = ("test", "first", "all"), 45, 6
ADMINISTRATOR, SECOND = "mei", ("ines", "noor")
state = {"packages": {}, "wanted": {}, "rollouts": [], "reports": {}}
if STATE.exists():
    state.update(json.loads(STATE.read_text()))
lock = threading.RLock()


def tell(**what):
    note(LOG, **what)
    if "alert" in what:
        threading.Thread(target=program_call, args=(FINDINGS + "alert", "POST", what), daemon=True).start()


def fetch(version, who):
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        raise No(400, "a version looks like 1.5.0")
    try:
        data = program_call(f"{MAKER}lab-greeting-{version}.apk", raw=True)
    except No:
        raise No(404, f"the maker has no version {version}") from None
    STORE.mkdir(exist_ok=True)
    new = Path(f"/tmp/{version}.apk")
    new.write_bytes(data)
    checked = subprocess.run(["apk", "verify", "--keys-dir", "/lab/maker", str(new)], capture_output=True, text=True)
    if checked.returncode:
        why = (checked.stdout + checked.stderr).strip().split(": ")[-1]
        tell(alert="an update was refused", to="omar", version=version, why=why, asked=who)
        raise No(422, f"version {version} stays out: {why}")
    with lock:
        (STORE / f"{version}.apk").write_bytes(data)
        state["packages"][version] = {"sha256": hashlib.sha256(data).hexdigest(), "fetched": stamp(), "by": who}
        keep(STATE, state)
    tell(fetched=version, by=who, sha256=state["packages"][version]["sha256"])
    return {"version": version, "signature": "the maker's", **state["packages"][version]}


def fits(name, version):
    r = state["reports"].get(name, {})
    return r.get("installed") == r.get("running") == version


def roll(one):
    for stage in STAGES:
        mine = [n for n, ring in RINGS.items() if ring == stage]
        with lock:
            before = {n: state["wanted"][n]["version"] for n in mine}
            state["wanted"].update({n: {"version": one["version"], "copy": one["copy"], "since": time.time()} for n in mine})
            one["state"] = f"stage {stage}: {', '.join(mine)}"
            keep(STATE, state)
        tell(rollout=one["n"], stage=stage, systems=mine, version=one["version"])
        until, well, sick = time.time() + WAIT, None, []
        while time.time() < until and not sick:
            time.sleep(1)
            fresh = {n: state["reports"].get(n, {}) for n in mine if state["reports"].get(n, {}).get("at", 0) > state["wanted"][n]["since"]}
            sick = [n for n, r in fresh.items() if r["running"] == one["version"] and not r["well"]]
            done = len(fresh) == len(mine) and all(fits(n, one["version"]) and r["well"] for n, r in fresh.items())
            well = (well or time.time()) if done else None
            if well and time.time() - well > SOAK:
                break
        if sick or not well:
            why = f"{', '.join(sick)} isn't well with it" if sick else "not every system runs it in time: " + ", ".join(n for n in mine if not fits(n, one["version"]))
            with lock:
                if sick:   # a system that only waits for its restart keeps the mended version
                    state["wanted"].update({n: {"version": before[n], "copy": False, "since": time.time()} for n in mine})
                one["state"] = f"stopped at stage {stage}: {why}"
                keep(STATE, state)
            return tell(alert="a rollout stopped", to="mei", rollout=one["n"], version=one["version"], stage=stage, why=why, back=before if sick else None)
    with lock:
        one["state"] = "done"
        keep(STATE, state)
    tell(rollout=one["n"], done=one["version"])


def answer(call):
    what, body = (call.method, call.path), call.body
    if call.program in RINGS:
        name, wanted = call.program, state["wanted"].get(call.program)
        if what == ("GET", "/wanted"):
            return {**wanted, "sha256": state["packages"][wanted["version"]]["sha256"]} if wanted else {}
        if what == ("GET", "/package") and call.query["version"] in state["packages"]:
            return (STORE / f"{call.query['version']}.apk").read_bytes()
        if what == ("POST", "/report"):
            state["reports"][name] = {**body, "at": time.time()}
            return {"written": True}
    if call.program:
        raise No(403, "that isn't for this program")
    if what == ("GET", "/rollouts"):
        return state["rollouts"][-5:]
    if what == ("GET", "/packages"):
        return state["packages"]
    if what == ("POST", "/fetch"):
        if call.person != ADMINISTRATOR:
            raise No(403, "Mei fetches updates")
        return fetch(body["version"], call.person)
    with lock:
        if what == ("POST", "/rollouts"):
            if call.person != ADMINISTRATOR:
                raise No(403, "Mei asks for a rollout")
            if body["version"] not in state["packages"] or not body["why"]:
                raise No(400, "fetch the version first, and give a reason")
            one = {"n": len(state["rollouts"]) + 1, "version": body["version"], "why": body["why"], "copy": bool(body.get("copy")), "asked by": call.person, "state": "waits for a second person"}
            state["rollouts"].append(one)
        elif what == ("POST", "/rollouts/approve"):
            one = state["rollouts"][-1 if body["n"] == "last" else int(body["n"]) - 1]
            if call.person == one["asked by"] or call.person not in SECOND:
                raise No(403, "a second person approves a rollout: Ines or Noor")
            if one["state"] != "waits for a second person":
                raise No(409, f"rollout {one['n']} is past that: {one['state']}")
            if any(r["state"].startswith("stage") for r in state["rollouts"]):
                raise No(409, "another rollout is under way")
            one.update({"approved by": call.person, "state": "begins"})
            threading.Thread(target=roll, args=(one,), daemon=True).start()
        else:
            raise No(404, "there is nothing here")
        keep(STATE, state)
        tell(rollout=one["n"], version=one["version"], state=one["state"], by=call.person)
        return one


if __name__ == "__main__":
    keep_fresh()
    while not state["packages"]:   # the version that everybody has before the lab begins
        try:
            fetch("1.4.0", "the lab")
            state["wanted"] = {n: {"version": "1.4.0", "copy": False, "since": 0} for n in RINGS}
        except (No, OSError) as error:
            print("not yet:", error, flush=True)
            time.sleep(2)
    for r in state["rollouts"]:
        if r["state"].startswith(("stage", "begins")):
            r["state"] = "stopped: the patch service started again. Ask for it once more"
    keep(STATE, state)
    print("patch is ready", flush=True)
    serve(answer)
