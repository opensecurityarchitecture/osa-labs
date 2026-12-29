"""What sits on the firewall: it loads the rules that the policy manager signed, says what is live, cuts a zone off, and sends a record of the traffic.

It keeps the last approved rules on its own disk. So it goes on without the policy manager, and security operations can isolate a zone or load the approved
rules here directly.

Where there are two firewalls, this program runs on both. OUTER=yes makes it load the rules that cross the outer one: those with an end outside.
"""

import hashlib
import json
import os
import subprocess
import threading
import time
from pathlib import Path

import rules
from common import No, keep, keep_fresh, note, program_call, serve, signed, stamp

APPROVED, CUT, LOG = Path("/state/approved.json"), Path("/state/cut-off.json"), "/evidence/firewall.jsonl"
OUTER, NAME = bool(os.environ.get("OUTER")), os.environ.get("NAME", "zone-firewall")
SECURITY, ANSWERS = {"omar"}, {"allowed": "allowed", "refused": "refused", "noticed": "let through, and no rule names it"}
approved = json.loads(APPROVED.read_text()) if APPROVED.exists() else None
cut_off = json.loads(CUT.read_text()) if CUT.exists() else {}
loading, waiting, expected = threading.Lock(), [], None


def addresses():
    """Each zone's networks and each machine's addresses, from the lab network's own list."""
    out = json.loads(Path("/addresses.json").read_text())
    return {**out["zones"], **{name.removesuffix(".osa.test"): both for name, both in out["machines"].items()}}


def nft(*words, text=None):
    got = subprocess.run(["nft", *words], input=text, capture_output=True, text=True)
    if got.returncode:
        raise OSError(got.stderr.strip()[:300])
    return got.stdout


def shown():
    """The live rules without their counters, so that two readings can be compared."""
    return nft("-s", "list", "chain", "inet", "lab", "managed")


def load(why):
    global expected
    with loading:
        nft("-f", "-", text=rules.nft(approved["set"], addresses(), cut_off, outer=OUTER))
        expected = shown()
    note(LOG, did="loaded", serial=approved["set"]["serial"], commit=approved["set"]["commit"], cut_off=sorted(cut_off), why=why)


def accept(raw, signature, who):
    """Approved rules come signed, and newer than the ones that are live. Who carries them here makes no difference."""
    global approved
    if not signed(raw, signature, "/lab/policy.pub"):
        raise No(403, "these rules don't carry the policy manager's signature")
    new = json.loads(raw)
    if approved and new["serial"] < approved["set"]["serial"]:
        raise No(409, f"rules {approved['set']['serial']} are live, and {new['serial']} are older")
    old, approved = approved, {"set": new, "signature": signature}
    try:
        load(f"sent by {who}")
    except (OSError, KeyError) as error:
        approved = old   # nft takes a file whole or not at all, so the old rules never stopped
        raise No(422, f"the firewall can't load them, and keeps the ones it has: {error}") from None
    keep(APPROVED, approved)
    return {"live": new["serial"]}


def compare():
    with loading:
        now = shown()
    lines, before = now.splitlines(), (expected or "").splitlines()
    return {"serial": approved and approved["set"]["serial"], "as approved": now == expected, "fingerprint": hashlib.sha256(now.encode()).hexdigest()[:16],
            "only live": [line.strip() for line in lines if line not in before], "only approved": [line.strip() for line in before if line not in lines]}


def answer(call):
    global cut_off
    who = call.program or call.person
    if (call.method, call.path) == ("POST", "/rules") and who in ("policy", *SECURITY):
        return accept(call.raw, call.signature, who)
    if (call.method, call.path) == ("GET", "/live") and (who == "policy" or call.person):
        return {**compare(), "cut off": cut_off}
    if (call.method, call.path) == ("POST", "/again") and who in ("policy", *SECURITY):
        load(f"again, for {who}")
        return compare()
    if call.method == "POST" and call.path in ("/isolate", "/release") and who in SECURITY:
        zone, began = call.body["zone"], time.time()
        if zone not in {n for name, m in approved["set"]["plan"]["machines"].items() if m.get("managed", True) for n in (name, m["zone"])}:
            raise No(404, f"{zone} is no zone and no machine behind these rules")
        cut_off = {**cut_off, zone: {"by": who, "since": stamp(), "why": call.body.get("why", "")}} if call.path == "/isolate" else {z: v for z, v in cut_off.items() if z != zone}
        load(f"{who}: {call.path[1:]} {zone}. {call.body.get('why', '')}")
        keep(CUT, cut_off)
        stops = [f"{r['from']} to {r['to']}:{r['port']}, {r['reason']}" for r in rules.still_on(approved["set"])
                 if zone in rules.ends(r, approved["set"]["plan"]["machines"])]
        return {"cut off": sorted(cut_off), "what stops" if call.path == "/isolate" else "what works again": stops, "seconds": round(time.time() - began, 2)}
    note(LOG, did="refused", who=who, asked=f"{call.method} {call.path}")
    raise No(403, "the firewall takes rules from the policy manager, and an isolation from security operations")


def names():
    return {a: name for name, both in addresses().items() for a in both if "/" not in a}


def watch():
    """Once a second: who talked to whom, and what was refused. A new rule set empties nothing, so each pair is counted from where it stood.

    The firewall forgets a pair after two quiet minutes. This program forgets it then too, or the same single packet tried again would look like no change.
    """
    stood = {}
    while True:
        time.sleep(1)
        if not approved:
            continue
        try:
            if "no approved rules yet" in shown():
                load("the firewall was set up again")   # a lab joined or left, and that rewrites the table
            known, found = names(), []
            for name, says in ANSWERS.items():
                for end in ("", "6"):
                    listed, before, stood[name + end] = json.loads(nft("-j", "list", "set", "inet", "lab", name + end))["nftables"], stood.get(name + end, {}), {}
                    for item in next(x["set"] for x in listed if "set" in x).get("elem", []):
                        source, target, proto, port = item["elem"]["val"]["concat"]
                        count, key = item["elem"]["counter"]["packets"], (source, target, str(proto), port)
                        stood[name + end][key] = count
                        if count != before.get(key) and (count < before.get(key, 0) or key not in before or name == "refused"):
                            found.append({"time": stamp(), "from": known.get(source, source), "to": known.get(target, target), "address": source, "port": port, "protocol": str(proto), "answer": says})
            waiting.extend(found)
        except (OSError, KeyError, StopIteration, ValueError) as error:
            print("error:", type(error).__name__, str(error)[:200], flush=True)


def send():
    while True:
        time.sleep(0.5)
        if batch := waiting[:200]:
            try:
                program_call("https://flow-records.osa.test:8443/records", "POST", batch)
                del waiting[:len(batch)]
            except (OSError, No) as error:   # they wait here until the records answer again
                print("the records don't answer:", str(error)[:120], flush=True)
                time.sleep(2)


keep_fresh()
if approved:
    try:
        load("the firewall's program started")
    except OSError as error:
        print("error:", error, flush=True)
for job in (watch, send):
    threading.Thread(target=job, daemon=True).start()
print(f"{NAME} is ready", flush=True)
serve(answer, port=8445)
