#!/usr/bin/env python3
"""Tries the sixteen steps of SP-040, each with the test the pattern gives for it. Run it with: lab test"""

import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOP = HERE.parent.parent
sys.path.insert(0, str(TOP / "base"))
from results import LAB, finish, guarded, record  # noqa: E402

STEPS = [
    ("find", "Find where cryptography is used", "Source code and SSH, which a scan of the network doesn't show"),
    ("policy-set", "Set the approved algorithms", ""),
    ("connect", "Agree a hybrid session key", "A browser. The clients here are OpenSSL and curl"),
    ("renew", "Replace P-256 public chains", "A public certificate authority. The lab has one of its own"),
    ("rank", "Decide what to move next", ""),
    ("ask", "Ask suppliers for dates", "A conversation with each supplier"),
    ("route", "Single route to old systems", ""),
    ("isolate", "Isolate systems that can't move", ""),
    ("hardware", "Upgrade the key hardware", "Key hardware. The lab's keys are files"),
    ("wrap", "Re-encrypt the data keys", ""),
    ("new-ca", "Add post-quantum certificates", ""),
    ("sign-code", "Add a post-quantum signature", "Signing keys inside key hardware"),
    ("verify", "Install only verified software", ""),
    ("report", "Report classical sessions", ""),
    ("judge", "Check a reported break", "An exercise with people: somebody brings a false claim, and the team decides that day"),
    ("replace", "Replace the exposed keys", "Clients that refuse a revoked certificate"),
]
E, L = LAB / "evidence/sp-040", LAB / "sp-040"
HYBRID = "X25519MLKEM768"
ONE = """
import socket, subprocess, sys
host, *more = sys.argv[1:]
try:
    socket.create_connection((host, 443), 4).close()
except OSError as error:
    sys.exit(f"no way in: {type(error).__name__}")
got = subprocess.run(["openssl", "s_client", "-connect", host + ":443", "-servername", host, "-CAfile", "/served/trust.pem", "-ign_eof", *more], input=b"GET / HTTP/1.0\\r\\n\\r\\n", capture_output=True, timeout=12)
print((got.stdout + got.stderr).decode(errors="replace"))
"""


def run(*args, stdin=None, timeout=60):
    try:
        out = subprocess.run(args, input=stdin, capture_output=True, text=True, timeout=timeout)
        return (out.stdout + out.stderr).strip()
    except subprocess.TimeoutExpired:
        return "timed out"


def crypto(who, *cmd):
    return run("env", "IN=SP-040", str(TOP / "lab"), "as", who, "crypto", *cmd)


def client(zone, host, *more, files=()):
    """OpenSSL in a container of its own, in any zone. Kit's laptop, when the zone isn't one where Kit belongs."""
    out = run("docker", "run", "--rm", "--network", f"osa-{zone}", "-u", f"{os.getuid()}:{os.getgid()}", "--cap-drop", "ALL", "-v", f"{LAB}/network/hosts:/etc/hosts:ro", "-v", f"{L}/served/trust.pem:/served/trust.pem:ro",
              *(x for f in files for x in ("-v", f)), "osa-crypto:lab", "python", "-c", ONE, f"{host}.lab.test", *more)
    group = re.search(r"Negotiated TLS1.3 group: (\S+)|Peer Temp Key: (?:ECDH, )?([^,\n]+)", out)
    return {"group": next((g for g in group.groups() if g and g != "<NULL>"), "none") if group else "none", "checked": "Verify return code: 0 (ok)" in out, "page": "says hello" in out, "all": out}


def alerts(since, what, seconds=8):
    end = time.time() + seconds
    while True:
        got = [json.loads(x) for x in (E / "inventory/alerts.jsonl").read_text().splitlines()[since:]] if (E / "inventory/alerts.jsonl").exists() else []
        if [a for a in got if what in a["alert"]] or time.time() > end:
            return [a for a in got if what in a["alert"]]
        time.sleep(0.5)


def count():
    path = E / "inventory/alerts.jsonl"
    return len(path.read_text().splitlines()) if path.exists() else 0


def settled(group, host="payments", seconds=15):
    """The servers load new settings by themselves, within a second or two."""
    end = time.time() + seconds
    while time.time() < end:
        if client("outside", host)["group"] == group:
            return True
        time.sleep(0.5)
    return False


def inventory():
    crypto("mei", "scan")
    return {(p["system"], p["use"], c["name"]) for c in json.loads((E / "inventory/cbom.json").read_text())["components"] for p in [{x["name"]: x["value"] for x in c["properties"]}]}


def before():
    crypto("mei", "apply", "before")
    if not settled("X25519"):
        raise RuntimeError("the lab didn't go back to its start")
    crypto("ana", "backup"), crypto("nia", "rewrap")
    shutil.rmtree(L / "data/releases", ignore_errors=True)
    (L / "data/installed").unlink(missing_ok=True)
    crypto("ana", "sign", "1.0"), crypto("ana", "install", "1.0")
    started = inventory()
    step = "Find where cryptography is used"
    record(step, "the scan finds the old key exchange, the old certificates and the old wrapping", {("www", "groups", "X25519"), ("www", "certificate_keys", "P-256"), ("backups", "wrapped_with", "ECDH-P256")} <= started, sorted(started)[:6])
    record(step, "and the controller, which nobody can scan, from the calls it got", ("controller", "certificate_keys", "RSA-2048") in started and ("controller", "groups", "P-256") in started, [x for x in started if x[0] == "controller"])
    first = crypto("noor", "rank")
    rows = re.findall(r"^\d+\. (\w+): .*Owner \w+, move by \d{4}-\d\d-\d\d, secret until \d{4}", first, re.M)
    record("Decide what to move next", "every system has an owner, a date and the year until which its data stays secret", len(rows) == 6, first)
    record("Decide what to move next", "the exposed service with the longest secrets comes first", rows[:1] == ["payments"], rows)


def move():
    was = run("docker", "inspect", "-f", "{{.State.StartedAt}}", "osa-sp-040-www-1", "osa-sp-040-payments-1", "osa-sp-040-gateway-1")
    said = crypto("mei", "apply", "after")
    ok = settled(HYBRID)
    now = run("docker", "inspect", "-f", "{{.State.StartedAt}}", "osa-sp-040-www-1", "osa-sp-040-payments-1", "osa-sp-040-gateway-1")
    record("Set the approved algorithms", "one command moves every server, and none of them restarts", ok and was == now, said)
    every = client("outside", "www", "-groups", "X25519:P-256:P-384:X25519MLKEM768")
    record("Set the approved algorithms", "a client that offers every group, and sends a key for X25519 only, still ends up with the hybrid one", every["group"] == HYBRID, every["group"])
    found = inventory()
    wrong = [x for x in found if x[1] == "certificate_keys" and x[0] != "controller" and x[2] == "P-256"]
    record("Replace P-256 public chains", "no certificate in use has a key on P-256, at any level", not wrong and ("www", "certificate_keys", "P-384") in found, wrong)


def connect():
    step = "Agree a hybrid session key"
    new, old = client("outside", "www"), client("outside", "www", "-groups", "X25519", "-sigalgs", "ECDSA+SHA384")
    record(step, "a new client agrees X25519MLKEM768, and the server's certificate checks out", new["group"] == HYBRID and new["checked"] and new["page"], new["group"])
    record(step, "an old client still gets the public page", old["group"] == "X25519" and old["checked"] and old["page"], old["group"])
    curl = run(str(TOP / "lab"), "kali", "curl", "-sk", "--curves", HYBRID, "https://www.lab.test")
    record(step, "so does curl with hybrid key exchange only", "says hello" in curl, curl)


def chain():
    said = crypto("mei", "chains")
    record("Add post-quantum certificates", "the new chain is ML-DSA at each level", bool(re.search(r"www +a new client +ML-DSA-65 < ML-DSA-65", said)) and "ML-DSA-87 (new chain root)" in said, said)
    issuing = run("openssl", "x509", "-in", str(L / "trust/new/issuing.pem"), "-noout", "-issuer")
    record("Add post-quantum certificates", "and the old authority signed none of it", "new chain root" in issuing and "old" not in issuing, issuing)


def old_system():
    at = count()
    good = client("admin", "gateway")
    for zone in ("outside", "admin", "apps", "security"):
        got = client(zone, "controller")
        record("Single route to old systems", f"nobody reaches the controller from {zone}", "no way in" in got["all"], got["all"][-120:], good["page"])
    record("Single route to old systems", "the gateway answers with hybrid key exchange, and passes the call on", good["group"] == HYBRID and "controller says hello" in good["all"], good["group"])
    plugged = client("old", "controller", "-tls1_2", "-CAfile", "/c.pem", files=(f"{L}/served/gateway/controller-ca.pem:/c.pem:ro",))
    seen = alerts(at, "stranger")
    record("Isolate systems that can't move", "a laptop in the controller's own segment gets no answer without a device certificate", not plugged["page"] and "No required SSL certificate was sent" in plugged["all"], plugged["all"][-200:], good["page"])
    record("Isolate systems that can't move", "and security operations hear about it", bool(seen), seen[:1])


def backups():
    crypto("mei", "apply", "before"), settled("X25519"), crypto("ana", "backup")
    old = crypto("ana", "keys")
    crypto("mei", "apply", "after"), settled(HYBRID)
    data = {p.name: json.loads(p.read_text())["data"] for p in (L / "data/backups").glob("*.json")}
    said, new = crypto("nia", "rewrap"), crypto("ana", "keys")
    record("Re-encrypt the data keys", "every backup's key is wrapped with ML-KEM, older ones included", "ECDH" in old and "ECDH" not in new and new.count("ML-KEM-768") == len(data), new[-200:])
    record("Re-encrypt the data keys", "the data itself didn't change, and it can be read", "25 customer records" in crypto("ana", "read") and data == {p.name: json.loads(p.read_text())["data"] for p in (L / "data/backups").glob("*.json")}, said)
    record("Re-encrypt the data keys", "the old wrapping key is gone", not (L / "trust/data/ECDH-P256.key").exists(), said)


def releases():
    version = f"2.{int(time.time())}"
    signed, good = crypto("ana", "sign", version), crypto("ana", "install", version)
    record("Add a post-quantum signature", "a release has two valid signatures, one of them ML-DSA", "ECDSA-P384 and ML-DSA-65" in signed and "installed" in good, signed)
    at, bad = count(), f"2.{int(time.time()) + 100}"
    crypto("ana", "sign", bad)
    seals = L / "data/releases" / bad / "signatures.json"
    text = json.loads(seals.read_text())
    seals.write_text(json.dumps({"ECDSA-P384": text["ECDSA-P384"]}))
    said = crypto("ana", "install", bad)
    record("Install only verified software", "a package without its post-quantum signature is refused", "ML-DSA-65 signature is missing" in said, said, "installed" in good)
    seals.write_text(json.dumps(text))
    program = L / "data/releases" / bad / "program"
    program.write_text("another program\n")
    changed = crypto("ana", "install", bad)
    record("Install only verified software", "so is an altered one", "doesn't match" in changed, changed, "installed" in good)
    older = crypto("ana", "install", "1.0")
    record("Install only verified software", "and one that is older than what is installed", "this one is older" in older, older, "installed" in good)
    seen = alerts(at, "installer refused")
    record("Install only verified software", "each refusal is an alert", len(seen) == 3, seen)


def classical():
    at = count()
    good, bad = client("outside", "payments"), client("outside", "payments", "-groups", "X25519")
    seen = alerts(at, "without post-quantum")
    record("Report classical sessions", "a client that offers only X25519 is refused where the policy asks for hybrid", bad["group"] == "none" and not bad["page"], bad["all"][-200:], good["page"])
    record("Report classical sessions", "and security operations hear about it, with its address", bool(seen) and seen[0]["client"].startswith("203.0.113."), seen[:1])
    client("outside", "www", "-groups", "X25519")
    said = crypto("omar", "sessions")
    record("Report classical sessions", "the log says how many sessions were classical", bool(re.search(r"^www .*X25519 \d+", said, re.M)) and HYBRID in said, said)


def broken():
    inventory()
    start = time.time()
    said = crypto("omar", "exposed", "X25519")
    record("Check a reported break", "the systems that depend on a named algorithm are known in seconds, with their owners", "www: X25519 in its groups. Owner ana" in said and time.time() - start < 20, said)
    drilled = crypto("nia", "drill")
    record("Replace the exposed keys", "a new authority and a new certificate on every server, inside a minute", "3 of 3 servers" in drilled, drilled)
    after = client("outside", "www")
    record("Replace the exposed keys", "and clients that trust the root notice nothing", after["checked"] and after["page"], after["group"])


def rights():
    """The desks: a developer can't change the policy, and nobody but the custodian and the administrator sees an authority's key."""
    said = [crypto("ana", "apply", "before"), crypto("omar", "drill"), crypto("noor", "apply", "before")]
    record("Set the approved algorithms", "a developer, an analyst and an architect can't put a policy in force", all("refused" in s or "Read-only" in s for s in said), said)


if __name__ == "__main__":
    begun = time.time()
    for test in (before, move, connect, chain, old_system, backups, releases, classical, broken, rights):
        guarded(test)
    sys.exit(finish(HERE, STEPS, {"openssl": "3.5", "nginx": "1.30"}, begun))
