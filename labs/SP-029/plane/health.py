"""
Device management, in small: the inventory of computers, their reports on their own health, and what security operations say about them. Each report is signed with
the key of the computer that it is about, so the gateway that passes it on can't change it. What the decision point needs to know goes there as a signed event.
"""

import json
import secrets
import threading
import time
from pathlib import Path

from common import No, keep, keep_fresh, program_call, serve
from keycloak import signed
from zero import COMPLIANCE, DECIDES, REPORT, Tell, sealed

ME, KEY, STATE = "https://device-health.osa.test:8443", "/keys/events.pem", Path("/state/devices.json")
inventory = json.loads(Path("/keys/inventory.json").read_text())   # computer: whose it is, its certificate's number and its public key
turn, tell = threading.RLock(), Tell("/evidence/device-health.jsonl")
state = json.loads(STATE.read_text()) if STATE.exists() else {"seq": 0, "devices": {}}


def send(device, was=None, now=None, why=None):
    """The state of one computer, and the change in it under the name that the CAEP standard gives it."""
    with turn:
        held = state["devices"].setdefault(device, {"risk": "low", "lost": False, "report": None})
        state["seq"] += 1
        events = {REPORT: {"owner": inventory[device]["owner"], "serial": inventory[device]["serial"], **held}}
        if now:
            events[COMPLIANCE] = {"previous_status": was, "current_status": now, "event_timestamp": int(time.time()), "initiating_entity": "admin", "reason_admin": why}
        said = {"iss": ME, "aud": DECIDES, "iat": int(time.time()), "jti": secrets.token_hex(12), "seq": state["seq"], "sub_id": {"format": "opaque", "id": device}, "events": events}
        keep(STATE, state)
        program_call(f"{DECIDES}/events", "POST", {"event": signed(said, KEY, {"typ": "secevent+jwt", "kid": "1"})})
        return {"computer": device, "owner": events[REPORT]["owner"], **held}


def reported(call):
    if call.program != "access-gateway":
        raise No(403, "reports come in through the gateway")
    device = call.body["device"]
    if device not in inventory:
        raise No(403, "this computer isn't in the inventory")
    said = sealed(call.body["report"], "report+jwt", [inventory[device]["key"]])
    if said["device"] != device or not time.time() - 60 < said["at"] < time.time() + 10:
        raise No(400, "this report is about another computer, or too old")
    with turn:
        held = state["devices"].setdefault(device, {"risk": "low", "lost": False, "report": None})
        if held["report"] and said["at"] < held["report"]["at"]:
            raise No(400, "a newer report is here already")
        held["report"] = {"at": said["at"], **{k: said.get(k) is True for k in ("patched", "encrypted", "watched")}}
    tell(event="report", device=device, **held["report"])
    return send(device)


def marked(call):
    """What a person in security operations says about a computer."""
    if call.person != "omar":
        raise No(403, f"{call.person or 'a program'} doesn't decide about computers. Security operations do")
    device, risk = f"{call.body['who']}.devices.osa.test", call.body.get("risk")
    if device not in inventory or (risk is not None and risk not in ("low", "medium", "high")):
        raise No(400, "say whose computer, and low, medium or high")
    with turn:
        held = state["devices"].setdefault(device, {"risk": "low", "lost": False, "report": None})
        bad = held["risk"] == "high" or held["lost"]
        held.update({"risk": risk} if risk else {"lost": call.body["lost"] is True})
        worse = held["risk"] == "high" or held["lost"]
    tell(event="marked", device=device, risk=held["risk"], lost=held["lost"], by=call.person)
    return send(device, *(("compliant", "not-compliant") if worse and not bad else ("not-compliant", "compliant") if bad and not worse else (None, None)), "lost" if held["lost"] else f"the risk is {held['risk']}")


def answer(call):
    if (call.method, call.path) == ("POST", "/report"):
        return reported(call)
    if (call.method, call.path) == ("POST", "/mark"):
        return marked(call)
    if (call.method, call.path) == ("GET", "/devices") and call.person:
        with turn:
            return {d: {"owner": i["owner"], **state["devices"].get(d, {"report": None})} for d, i in inventory.items()}
    raise No(404, "nothing here answers to that")


def rounds():
    """The decision point says what it heard last. When that is less than what was sent, it was away or was rebuilt, and gets the state of every computer."""
    ready = False
    while True:
        try:
            with turn:
                if not state["seq"] or program_call(f"{DECIDES}/heard")["heard"] < state["seq"]:
                    for device in inventory:
                        send(device)
            if not ready:
                ready = True
                print("device-health is ready", flush=True)
        except (OSError, No) as error:
            print("the decision point doesn't answer:", type(error).__name__, flush=True)
        time.sleep(3)


if __name__ == "__main__":
    keep_fresh()
    threading.Thread(target=rounds, daemon=True).start()
    serve(answer, callers="/lab/trust.pem")
