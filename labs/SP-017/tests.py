#!/usr/bin/env python3
"""Tries the sixteen steps of SP-017, each with the test the pattern gives for it. Run it with: lab test"""

import json
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOP = HERE.parent.parent
sys.path[:0] = [str(TOP / "base"), str(HERE / "plane")]
from results import LAB, finish, guarded, record  # noqa: E402

STEPS = [
    ("list", "List what each system needs", "60 days of records with a month-end. The lab has minutes"),
    ("group", "Group systems into zones", ""),
    ("approve", "Approve each rule", ""),
    ("enforce", "Enforce one zone at a time", ""),
    ("join", "Assign each device to a zone", "802.1X, the quarantine network and ARP inspection"),
    ("check", "Check every connection", "Ten servers. The lab has six behind these rules"),
    ("signin", "Sign in at the directory", "A directory with Kerberos and LDAP"),
    ("services", "Use the shared services", "DNS and time"),
    ("open", "Open one application", ""),
    ("workload", "Check the calling workload", ""),
    ("admin", "Single access route", "The gateway itself, which SP-037's lab builds"),
    ("tier", "Separate administration by tier", "Accounts and workstations for each tier"),
    ("record", "Record and check the traffic", ""),
    ("test", "Test that the boundaries hold", "A yearly penetration test"),
    ("remove", "Remove old rules", "Six months. A day in the lab lasts ten seconds"),
    ("isolate", "Isolate the affected zone", ""),
]
NAME = {ident: name for ident, name, _ in STEPS}
L, E = LAB / "sp-017", LAB / "evidence/sp-017"
PLAN = json.loads((HERE / "network/plan.json").read_text())["machines"]
SERVERS = [name for name, m in PLAN.items() if m.get("managed", True) and m["zone"] != "users"]
WHERE = json.loads((LAB / "network/addresses.json").read_text())["machines"]


def run(*args, stdin=None, timeout=90):
    try:
        out = subprocess.run(args, input=stdin or "", capture_output=True, text=True, timeout=timeout)
        return (out.stdout + out.stderr).strip()
    except subprocess.TimeoutExpired:
        return "timed out"


def at(who, *cmd, **more):
    return run("bash", str(TOP / "base/desk.sh"), str(HERE), who, *cmd, **more)


def zones(who, *words, **more):
    text = at(who, "zones", *words, **more)
    try:
        return json.loads(text)
    except ValueError:
        return text


def on(machine, *cmd, **more):
    """A command on one of the lab's machines."""
    return run("docker", "exec", f"osa-sp-017-{machine}-1", *cmd, **more)


def knock(machine, *words):
    return on(machine, "python", "-B", "/try.py", *map(str, words))


def lines(path):
    return [json.loads(x) for x in path.read_text().splitlines() if x] if path.exists() else []


def flows(after, **having):
    return [r for r in lines(L / "records/records.jsonl") if r["time"] >= after and all(str(v) in str(r.get(k, "")) for k, v in having.items())]


def alerts(after, title, **having):
    return [r for r in lines(L / "records/alerts.jsonl") if r["time"] >= after and r["title"] == title and all(r.get(k) == v for k, v in having.items())]


def log(after, did):
    return [r for r in lines(E / "policy.jsonl") if r["time"] >= after and r["did"] == did]


def wait(ready, seconds=40):
    until = time.time() + seconds
    while time.time() < until:
        if got := ready():
            return got
        time.sleep(0.5)
    return ready()


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def firewall(*words, stdin=None):
    pid = run("docker", "inspect", "-f", "{{.State.Pid}}", "osa-firewall")
    return run("sudo", "nsenter", "-t", pid, "-n", "nft", *words, stdin=stdin)


def propose(who, idea):
    """The number of a new pull request, once the policy manager has said what it thinks."""
    made = zones(who, "rule", "propose", idea)
    if not isinstance(made, dict):
        return None, made
    number = str(made["pull request"])
    return number, wait(lambda: (seen := zones("noor", "rule", "review", number)) and isinstance(seen, dict) and seen["policy"] and seen["policy"][0])


def live(who, idea, second):
    """An idea all the way to the firewall."""
    began = now()
    number, said = propose(who, idea)
    zones(second, "rule", "approve", number)
    merged = wait(lambda: isinstance(got := zones(who, "rule", "merge", number), dict) and got, 20)
    return merged and wait(lambda: log(began, "live")), said


def needs():
    step, rules = NAME["list"], zones("noor", "rules")
    record(step, "every approved connection has a named owner and a reason", len(rules) >= 7 and all(r["owner"] and r["reason"] for r in rules), rules)
    began = now()
    port = 20000 + int(time.time()) % 20000   # another one each time, so that an older question doesn't answer for it
    knock("reports", "updates", port)   # nobody has asked for this one, and its zone only logs so far
    new = {"from": "reports", "to": "updates", "port": port}
    found = wait(lambda: flows(began, **new)) and zones("noor", "unexplained")
    record(step, "a connection that no rule names turns up as a question to ask", new in found, found)
    asked = zones("noor", "question", "reports", "updates", str(port), "2027-01-31", "Paul, what does the report server fetch here?")
    record(step, "it's then an open question with a date, and off the list", isinstance(asked, dict) and asked["until"] == "2027-01-31" and new not in zones("noor", "unexplained"), asked)


def group():
    step, plan = NAME["group"], zones("noor", "plan")
    boxes = json.loads(run("docker", "inspect", *[f"osa-sp-017-{n}-1" for n in PLAN if n != "broker"]))
    held = {b["Name"].split("-", 3)[3].rsplit("-", 1)[0]: {n.removeprefix("osa-"): (a["IPAddress"], a["GlobalIPv6Address"]) for n, a in b["NetworkSettings"]["Networks"].items()} for b in boxes}
    wrong = [n for n, there in held.items() if list(there) != [plan[n]["zone"]] or there[plan[n]["zone"]][0] != WHERE[f"{n}.osa.test"][0]]
    record(step, "each of the lab's ten machines stands in the one zone that the plan gives it, at its own address", len(held) == 10 and not wrong, wrong or held)
    record(step, "each has one owner, and the plan says what harm its loss does", all(m["owner"] and m["harm"] for m in plan.values()), plan)
    record(step, "test machines stand apart from the others", {plan["test-1"]["zone"], plan["test-2"]["zone"]}.isdisjoint(m["zone"] for n, m in plan.items() if not n.startswith("test")), plan)


def approve():
    step = NAME["approve"]
    good, said = propose("nils", "reports-to-ledger")
    fine = said and said.startswith("success")
    for idea, words in (("no-end-date", "no end date"), ("any-source", "open to any"), ("users-to-database", "from users to data")):
        number, said = propose("nils", idea)
        zones("noor", "rule", "approve", number)
        merged = zones("nils", "rule", "merge", number)
        record(step, f"refused, with the reason: {idea.replace('-', ' ')}", said and said.startswith("failure") and words in said and "refused" in str(merged), f"{said} {merged}", fine)
    alone = zones("nils", "rule", "merge", good)
    own = zones("nils", "rule", "approve", good)
    record(step, "the author can't approve a rule, or merge it without a second person", "refused" in str(alone) and "refused" in str(own), f"{alone} {own}")
    push = run("docker", "exec", "-i", "osa-sp-017-policy-1", "python", "-B", "-", stdin=PUSH)
    record(step, "nobody writes to the main branch directly, the policy manager included", push.startswith("refused"), push)


PUSH = """
import sys, base64
sys.path.insert(0, "/")
from common import *
fetch()
R = "https://code.osa.test:8443/api/v1/repos/network/rules/contents/zones/data.json"
old = program_call(R)
try:
    program_call(R, "PUT", {"branch": "main", "message": "x", "sha": old["sha"], "content": old["content"]})
    print("written")
except No as no:
    print("refused", no.code)
"""


def enforce():
    step, began = NAME["enforce"], now()
    modes = zones("noor", "list")
    record(step, "zones go one at a time: the shared zone only logs, with an end date, and the others block", modes["shared"]["mode"] == "log" and modes["shared"]["log until"] and all(z["mode"] == "block" for n, z in modes.items() if n != "shared"), modes)
    works = {end: knock("desktop-1", "ledger", 8443, *end) for end in ((), ("6",))}
    for end, name in (((), "IPv4"), (("6",), "IPv6")):
        got = knock("desktop-1", "ledger", 9999, *end)
        kept = wait(lambda: flows(began, **{"from": "desktop-1", "to": "ledger", "port": 9999, "answer": "refused", "address": WHERE["desktop-1.osa.test"][1 if end else 0]}))
        record(step, f"a port that no rule names is dropped over {name}, and recorded", got.startswith("dropped") and kept, f"{got} {kept}", works[end] == "open")
    let = knock("test-1", "updates", 445)
    kept = wait(lambda: flows(began, **{"from": "test-1", "to": "updates", "port": 445}))
    record(step, "in a zone that only logs, the same try passes and is recorded as unnamed", let in ("open", "refused by updates") and kept and "no rule" in kept[0]["answer"], f"{let} {kept}")
    before = knock("reports", "ledger", 8443)
    up, _ = live("nils", "reports-to-ledger", "noor")
    opened = wait(lambda: knock("reports", "ledger", 8443) == "open", 20)
    back = zones("nils", "rollback", "a rehearsal")
    record(step, "a rollback takes a new rule away again in under a minute", before.startswith("dropped") and isinstance(back, dict) and back["seconds"] < 60 and knock("reports", "ledger", 8443).startswith("dropped"), f"{before} {up} {back}", opened)
    _, held = propose("noor", "short-rule")
    began = now()
    zones("noor", "rule", "approve", str(back["pull request"]))
    merged = wait(lambda: isinstance(got := zones("nils", "rule", "merge", str(back["pull request"])), dict) and got, 20)
    settled = wait(lambda: log(began, "live"))
    record(step, "the repository gets a pull request that takes the rule out, and until it's merged no other change brings the rule back", held and held.startswith("failure") and "rolled back" in held and merged and settled and knock("reports", "ledger", 8443).startswith("dropped"), f"{held} {merged} {settled}")


def join():
    step = NAME["join"]
    open_there = {name: on(name, "python", "-B", "/try.py", "127.0.0.1", "445") for name in ("desktop-1", "desktop-2")}
    for end, name in (((), "IPv4"), (("6",), "IPv6")):
        got = knock("desktop-1", "desktop-2", 445, *end)
        record(step, f"one office computer can't reach the next over {name}", got.startswith("dropped"), got, set(open_there.values()) == {"open"})


def check():
    step, began = NAME["check"], now()
    tries = [(name, port) for name in SERVERS for port in (3389, 445, 5432)]
    code = "import subprocess, sys\njobs = [(n, p, subprocess.Popen(['python', '-B', '/try.py', n, p], stdout=-1, stderr=-1, text=True)) for n, p in (w.split(':') for w in sys.argv[1:])]\nfor n, p, j in jobs: print(n, p, ''.join(j.communicate()).split()[0])"
    got = [line.split() for line in on("desktop-1", "python", "-Bc", code, *[f"{n}:{p}" for n, p in tries]).splitlines()]
    behind = [x for x in got if PLAN[x[0]]["zone"] != "shared"]
    record(step, "from an office computer, RDP, SMB and a database port are dropped on every server whose zone blocks", len(behind) == 3 * (len(SERVERS) - 1) and all(x[2] == "dropped" for x in behind), got, knock("desktop-1", "ledger", 8443) == "open")
    missing = wait(lambda: not [t for t in behind if not flows(began, **{"from": "desktop-1", "to": t[0], "port": int(t[1])})] and "none")
    record(step, "each of those tries has a record", missing == "none", flows(began, **{"from": "desktop-1"}))


def services():
    step, began = NAME["services"], now()
    for target, port in (("desktop-1", 445), ("ledger-db", 5432)):
        got = knock("updates", target, port)
        record(step, f"the update server can't call {target}", got.startswith("dropped"), got, knock("desktop-1", "updates", 8443) == "open")
    heard = wait(lambda: alerts(began, "A server tried a connection that no rule names", **{"from": "updates", "to": "ledger-db"}))
    record(step, "and the records say that it tried", heard, heard)
    good, bad = at("ana", "install", "tool"), at("ana", "install", "tool-unsigned")
    record(step, "a package without the trusted signature isn't installed", "isn't installed" in bad, bad, "tool is installed" in good)


def application():
    step = NAME["open"]
    page = at("ana", "ledger")
    record(step, "from a user's computer the application answers with its sign-in page", "Sign in to the ledger" in page, page)
    direct = [at("ana", "try", "ledger-db", "5432", *end) for end in ((), ("6",))]
    record(step, "its database doesn't answer the same computer, over IPv4 or IPv6", all(d.startswith("dropped") for d in direct), direct, at("ana", "try", "ledger", "8443") == "open")
    inside = at("ana", "ledger", "sign-in")
    record(step, "after signing in, Ana sees the entries", "12 entries" in inside, inside)


def workload():
    step, began = NAME["workload"], now()
    works = "12 entries" in at("ana", "ledger", "sign-in")
    for end, name in (((), "IPv4"), (("6",), "IPv6")):
        got = knock("reports", "ledger-db", 5432, *end)
        record(step, f"a server in the database's own zone is turned away by the database's firewall, over {name}", got.startswith("dropped"), got, works)
    heard = wait(lambda: alerts(began, "A server tried a connection that no rule names", **{"from": "reports", "to": "ledger-db"}))
    record(step, "security operations gets an alert that names both", heard, heard)
    bare = run("docker", "exec", "-i", "osa-sp-017-ledger-1", "python", "-B", "-", stdin=BARE)
    record(step, "the right server without its certificate gets no session", "refused" in bare, bare, works)


BARE = """
import ssl, pg8000.native
context = ssl.create_default_context(cafile="/lab/ca.pem")
try:
    pg8000.native.Connection("ledger", host="ledger-db.osa.test", database="ledger", ssl_context=context, timeout=5)
    print("a session")
except Exception as error:
    print("refused:", str(error)[:150])
"""


def admin():
    step, began = NAME["admin"], now()
    there = on("ledger", "python", "-B", "/try.py", "127.0.0.1", "22")
    got = at("nils", "try", "ledger", "22")
    record(step, "from an administrator's own computer, a server's administration port doesn't answer", got.startswith("dropped"), got, there == "open")
    knock("test-1", "ledger", 22)
    heard = wait(lambda: alerts(began, "Administration port tried from outside the gateway", **{"from": "test-1", "to": "ledger", "port": 22}))
    record(step, "a try from another server is an alert", heard, heard)
    rule = [r for r in zones("noor", "rules") if r["port"] == 22]
    record(step, "the one rule for that port names the gateway", [r["from"] for r in rule] == ["broker"], rule)


def recorded():
    step, began = NAME["record"], now()
    got = knock("test-1", "reports", 5432)
    heard = wait(lambda: alerts(began, "A server tried a connection that no rule names", **{"from": "test-1", "to": "reports"}))
    record(step, "a server that contacts one it has never used is an alert with both names, within seconds", got.startswith("dropped") and heard, heard)
    found = lambda: flows(began, **{"from": "test-1", "to": "reports", "port": 514})
    said = on("test-1", "python", "-c", ONE_PACKET)
    once = len(wait(found))
    firewall("flush", "set", "inet", "lab", "refused")   # what the firewall does by itself after two quiet minutes
    time.sleep(3)
    said += on("test-1", "python", "-c", ONE_PACKET)
    record(step, "one refused packet, and the same again after the firewall forgot the first, are two records", wait(lambda: len(found()) == 2, 15), f"{said} {found()}", once == 1)
    run("docker", "exec", "osa-sp-017-flow-records-1", "sh", "-c", "echo '[]' > /state/pairs.json")
    run("docker", "restart", "-t", "2", "osa-sp-017-flow-records-1")
    wait(lambda: isinstance(zones("omar", "flows"), list))
    began = now()
    knock("test-1", "test-2", 445)
    first = wait(lambda: alerts(began, "Two servers connect for the first time", **{"from": "test-1", "to": "test-2"}))
    record(step, "the first contact of two servers is an alert even when a rule allows it", first, first)
    began = now()
    tried = run("docker", "run", "--rm", "-i", "--network", "osa-admin", "-u", f"{os.environ['LAB_UID']}:{os.environ['LAB_GID']}", "-v", f"{LAB}/network/hosts:/etc/hosts:ro", "-v", f"{L}/lab:/lab:ro", "-v", f"{LAB}/keys-service/people/nils.pem:/me.pem:ro",
                "-v", f"{LAB}/keys-service/people/nils-key.pem:/me-key.pem:ro", "osa-zones:lab", "python", "-B", "-", stdin=DELETE)
    heard = wait(lambda: alerts(began, "Somebody tried to change the records"))
    record(step, "a firewall administrator can read the records and can't delete one, and the try is an alert", "refused 403" in tried and heard, f"{tried} {heard}", "read" in tried)



ONE_PACKET = "import socket; socket.socket(type=socket.SOCK_DGRAM).sendto(b'x', ('reports.osa.test', 514))"
DELETE = """
import sys
sys.path.insert(0, "/")
from common import *
R, ME = "https://flow-records.osa.test:8443/records", ("/me.pem", "/me-key.pem")
print("read", len(program_call(R, pair=ME)))
try:
    program_call(R, "DELETE", pair=ME)
    print("deleted")
except No as no:
    print("refused", no.code)
"""


def boundaries():
    step = NAME["test"]
    before = run("bash", str(TOP / "lab"), "reach", timeout=300)
    record(step, "a test from every zone finds the network as the register says", "The network is what the register says" in before, before[-400:])
    began = now()
    source, target = WHERE["test-2.osa.test"][0], WHERE["test-1.osa.test"][0]
    firewall("insert", "rule", "inet", "lab", "managed", "ip", "saddr", source.rsplit(".", 1)[0] + ".0/24", "ip", "daddr", target, "tcp", "dport", "445", "accept")
    opened = knock("test-2", "test-1", 445)
    after = run("bash", str(TOP / "lab"), "reach", timeout=300)
    record(step, "a path opened by hand between two test zones is in the next test's report", "from old, test-1.osa.test port 445 is open" in after and "The network is what the register says" not in after, after[-500:], opened == "open")
    heard = wait(lambda: alerts(began, "The live rules differ from the approved ones"))
    record(step, "the policy manager sees that the firewall has a rule nobody approved", heard and "445" in str(heard), heard)
    state = zones("noor", "live")
    zones("nils", "again")
    record(step, "one command puts the approved rules back", state["as approved"] is False and zones("noor", "live")["as approved"] and knock("test-2", "test-1", 445).startswith("dropped"), state)


def old():
    step, began = NAME["remove"], now()
    up, said = live("noor", "short-rule", "nils")
    opened = wait(lambda: knock("test-2", "test-1", 445) == "open", 20)
    session = subprocess.Popen(["docker", "exec", "osa-sp-017-test-2-1", "python", "-B", "/try.py", "--hold", "test-1", "445"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    notice = lambda words: [n for n in lines(E / "notices.jsonl") if n["time"] >= began and n["rule"] == "short-path" and words in n["says"]]   # noqa: E731
    told = wait(lambda: notice("Ask for a new date"), 60)
    still = knock("test-2", "test-1", 445)
    record(step, "the owner hears a week before a rule ends, while it still works", told and told[0]["to"] == "noor" and still == "open", f"{up} {said} {told} {still}")
    gone = wait(lambda: notice("has ended"), 120)
    after = knock("test-2", "test-1", 445)
    record(step, "on the day the connection stops, and the owner hears that too", gone and after.startswith("dropped"), f"{gone} {after}", opened)
    said = session.communicate(timeout=30)[0]
    record(step, "a session that was open stops with it", "stopped after" in said, said)


def contain():
    step = NAME["isolate"]
    session = subprocess.Popen(["docker", "exec", "osa-sp-017-test-1-1", "python", "-B", "/try.py", "--hold", "test-2", "445"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    first = session.stdout.readline().strip()
    run("docker", "stop", "-t", "2", "osa-sp-017-policy-1")
    try:
        began = time.time()
        cut = zones("omar", "isolate", "old", "a rehearsal")
        said = session.communicate(timeout=30)[0]
        took = round(time.time() - began, 1)
        fresh = knock("test-1", "test-2", 445)
        record(step, "a zone is cut off in seconds without the policy manager, and the open session ends", isinstance(cut, dict) and "stopped after" in said and took < 60, f"{cut} {said} {took} s", first == "open")
        record(step, "a new connection fails as well", fresh.startswith("dropped"), fresh, first == "open")
        record(step, "security operations sees at once what else stops", isinstance(cut, dict) and any("test-1 to test-2:445" in x for x in cut["what stops"]), cut)
        others = knock("desktop-1", "ledger", 8443)
        record(step, "the other zones go on", others == "open", others)
        nils = zones("nils", "isolate", "apps")
        record(step, "nobody but security operations cuts a zone off", "refused (403)" in str(nils), nils)
        forged = at("omar", "python", "-B", "-c", FORGED)
        loaded = zones("omar", "load")
        record(step, "the firewall takes the signed rules from Omar's desk, and refuses changed ones", "refused 403" in forged and isinstance(loaded, dict), f"{forged} {loaded}")
    finally:
        zones("omar", "release", "old")
        run("docker", "start", "osa-sp-017-policy-1")
    back = wait(lambda: knock("test-1", "test-2", 445) == "open", 20)
    record(step, "after the release the zone works again", back, back)


FORGED = """
import sys, json
sys.path.insert(0, "/")
from common import *
new = json.load(open("/evidence/approved.json"))
new["zones"]["data"]["mode"] = "log"
new["serial"] += 1
try:
    program_call("https://zone-firewall.osa.test:8445/rules", "POST", json.dumps(new, sort_keys=True).encode(), {"X-Signature": open("/evidence/approved.sig").read()}, pair=("/me.pem", "/me-key.pem"))
    print("loaded")
except No as no:
    print("refused", no.code)
"""


def main():
    begun = time.time()
    for test in (group, approve, enforce, needs, join, check, services, application, workload, admin, recorded, contain, boundaries, old):
        guarded(test)
    versions = {"nftables": on("desktop-1", "nft", "--version").split()[1].lstrip("v"), "gitea": "28.5.0", "spire": "1.17.0"}
    return finish(HERE, STEPS, versions, begun)


if __name__ == "__main__":
    sys.exit(main())
