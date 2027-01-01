#!/usr/bin/env python3
"""Tries the sixteen steps of SP-031, each with the test the pattern gives for it. Run it with: lab test"""

import functools
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOP = HERE.parent.parent
sys.path.insert(0, str(TOP / "base"))
from results import finish, guarded, LAB, now, record, run, wait  # noqa: E402

wait = functools.partial(wait, seconds=150)   # a rule runs once a minute

STEPS = [
    ("choose", "Choose what to record and detect", "The cost of each source"),
    ("limit", "Limit the automatic actions", ""),
    ("separate", "Use a separate sign-in", "A FIDO2 key and a managed laptop. SP-010's lab tries the key"),
    ("rule", "Test and approve each rule", ""),
    ("enable", "Switch on the agreed logs", "DNS and cloud control events"),
    ("send", "Send logs off the system", "An hour without the link. The lab waits under a minute"),
    ("keep", "Keep a copy nobody can delete", "A separate account and building for the archive"),
    ("silent", "Report silent log sources", "Half the usual volume, which needs weeks of ordinary days"),
    ("detect", "Detect attacks and changes", "A baseline for each role"),
    ("enrich", "Add facts to each alert", ""),
    ("order", "Order a limited isolation", ""),
    ("isolate", "Save the state, then isolate", "A machine that encrypts its files, which is cut off first"),
    ("decide", "Decide on each alert", "A person at 03:00 on a Sunday"),
    ("handover", "Hand over to incident response", ""),
    ("hunt", "Search for missed attacks", "Twelve months of logs"),
    ("failure", "Report a platform failure", "A telephone. A file stands in for it"),
]
L, E = LAB / "sp-031", LAB / "evidence/sp-031"
RUN = f"{int(time.time()) % 100000:05d}".translate(str.maketrans("0123456789", "abcdefghij"))
NEW = "tmp" + RUN


def at(who, *cmd, **more):
    return run("bash", str(TOP / "base/desk.sh"), str(HERE), who, *cmd, **more)


def soc(who, *words, **more):
    text = at(who, "soc", *words, **more)
    try:
        return json.loads(text)
    except ValueError:
        return text


def docker(*args, **more):
    return run("docker", *args, **more)


def inside(service, code):
    return docker("exec", "-i", f"osa-sp-031-{service}-1", "python", "-B", "-", stdin="import sys\nsys.path.insert(0, '/')\nfrom common import *\n" + code)


def lines(file):
    return [json.loads(x) for x in (E / file).read_text().splitlines() if x] if (E / file).exists() else []


def alerts():
    """From the queue's own store, so that a wait doesn't start a desk each second."""
    file = L / "state/console/alerts.json"
    return json.loads(file.read_text()) if file.exists() else []


def alert(title, after, machine=None, having=""):
    """Once the queue is done with it: the analyst is called and the case is open, or a planned change explains it."""
    return next((a for a in alerts() if (a["case"] or a["planned"]) and a["title"] == title and a["queued"] >= after and machine in (None, a["machine"]) and having in a["message"]), None)


def age(text):
    return time.mktime(time.strptime(text[:19], "%Y-%m-%dT%H:%M:%S")) if text else 0


def firewall(*words):
    pid = docker("inspect", "-f", "{{.State.Pid}}", "osa-firewall")
    return run("sudo", "nsenter", "-t", pid, "-n", "nft", *words)


def keeper(code):
    """The archive's own administrator, with every right that there is."""
    return docker("run", "--rm", "-i", "--network", "osa-security", "-u", f"{os.environ['LAB_UID']}:{os.environ['LAB_GID']}", "-v", f"{LAB}/network/hosts:/etc/hosts:ro", "-v", f"{L}/lab:/lab:ro",
                  "-v", f"{L}/archive/accounts.json:/keys.json:ro", "osa-monitor:lab", "python", "-B", "-", stdin="import sys, json, re, time\nsys.path.insert(0, '/')\nfrom bucket import Archive\nKEYS = json.load(open('/keys.json'))\nkeeper = Archive('keeper', KEYS['keeper'])\n" + code)


TAMPER = """
name = sorted(keeper.names())[-1]
version = re.findall(r"<Key>" + re.escape(name) + r"</Key>.*?<VersionId>([^<]+)</VersionId>", keeper.call("GET", "/logs", {"versions": "", "prefix": name})[1].decode(), re.S)[0]
soon = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 2 * 86400))   # in two days: a date in the past is refused for being past, and would say nothing about the lock
short = f'<Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Mode>COMPLIANCE</Mode><RetainUntilDate>{soon}</RetainUntilDate></Retention>'.encode()
print(json.dumps({"delete": keeper.call("DELETE", f"/logs/{name}", {"versionId": version})[0], "shorten": keeper.call("PUT", f"/logs/{name}", {"retention": "", "versionId": version}, short)[0],
                  "still there": keeper.call("GET", f"/logs/{name}", {"versionId": version})[0]}))
"""


BROKEN = """
import sys
sys.path.insert(0, "/")
from common import No, program_call
good = {"machine": "billing", "minutes": 5, "kind": "accounts", "what": "a test"}
for bad in ({"kind": ["accounts"]}, {"minutes": 100000}, {"what": ""}):
    try:
        print(program_call("https://cases.osa.test:8443/changes", "POST", good | bad, pair=("/company.pem", "/company-key.pem")))
    except No as no:
        print(no.code)
"""


def said(text):
    try:
        return json.loads(text.splitlines()[-1])
    except (ValueError, IndexError):
        return {"why": text[-300:]}


# Every attack starts here, and the tests below look for what came of it. So the waits for the detection engine run at the same time.
BEGUN, GOT = {}, {}


def sign_list(text):
    """Grace's signature, with Grace's own key."""
    (L / "list/allowed.json").write_text(text)
    (L / "list/allowed.sig").write_text(run("sh", "-c", f"openssl dgst -sha384 -sign {L}/people/grace-key.pem {L}/list/allowed.json | base64 -w0"))


def begin():
    if "laptop-2" in soc("omar", "isolated"):
        soc("omar", "release", "laptop-2", "a", "new", "run", "of", "the", "tests")
    wait(lambda: all(time.time() - age(s["last"]) + time.timezone < 30 for s in json.loads((E / "sources.json").read_text()).values()), seconds=60)   # a laptop that was cut off until now has to find the way again
    planned = [c["until"] for c in soc("omar", "changes") if c["machine"] == "billing"]
    wait(lambda: now() > max(planned, default=""), seconds=1800)   # an exercise may have left a planned change open, and the first attack would count as part of it
    BEGUN["all"] = now()
    GOT["company"], GOT["edit"], GOT["vital"] = soc("mei", "--company", "alerts"), soc("omar", "rule", "edit", "password-file"), soc("omar", "isolate", "billing")
    GOT["tamper"] = said(keeper(TAMPER))
    GOT["user"] = at("mei", "ssh", "billing.osa.test", f"doas useradd {NEW} && doas usermod -aG wheel {NEW} && id {NEW}")
    GOT["automation"] = said(inside("automation", """
out = {}
for order, machine in (("run", "laptop-2"), ("isolate", "billing"), ("state", "laptop-2")):
    try:
        out[order] = program_call(f"https://isolation.osa.test:8443/{order}", "POST", {"machine": machine, "why": "a test of the limits"})
    except No as no:
        out[order] = f"{no.code} {no.why}"
print(json.dumps(out))
"""))


def choose():
    step, register = STEPS[0][1], json.loads((E / "register.json").read_text())
    rules = {p.parent.name for p in (HERE / "detections").glob("*/rule.yml")}
    record(step, "each rule that is live has a technique, a source, an owner and the time of its last test", rules <= set(register) and all(all(r.get(k) for k in ("technique", "source", "owner", "tested")) for r in register.values()), f"{len(register)} rules")
    sources = json.loads((E / "sources.json").read_text())
    record(step, "each source has an owner, and sent something in the last minute", len(sources) == 3 and all(s["owner"] and time.time() - age(s["last"]) + time.timezone < 60 for s in sources.values()), sources)


def limit():
    step, signed = STEPS[1][1], soc("omar", "allowed")
    record(step, "the analyst reads the list, with the manager's name and the person to call for anything else", isinstance(signed, dict) and signed["signed by"] == "grace" and "omar" in signed["for anything else, call"], signed)
    file = L / "list/allowed.json"
    before = file.read_text()
    file.write_text(before.replace('"isolations an hour": 5', '"isolations an hour": 500'))
    try:
        changed = soc("omar", "allowed")
        came = wait(lambda: alert("Administrator rights given", BEGUN["all"], "billing", NEW)) or {}   # the attack of begin(), seen while the list is broken
    finally:
        file.write_text(before)
    record(step, "a list that somebody changed afterwards lets nothing happen by itself", "nothing is automatic" in str(changed), changed, isinstance(signed, dict))
    record(step, "alerts still come while the list is broken, and say what nobody could look up", "the signed list" in str(came.get("missing")) and came.get("paged"), came)
    record(step, "and the broken list is an alert itself", got := wait(lambda: alert("Order to the isolation controls refused", BEGUN["all"], having="signature")), got)


def separate():
    step = STEPS[2][1]
    record(step, "an administrator's account of the company at the monitoring sign-in", "sign-in of its own" in str(GOT["company"]), GOT["company"], not str(soc("mei", "alerts")).startswith("refused"))
    got = wait(lambda: alert("Company account at the monitoring sign-in", BEGUN["all"], having="mei"))
    record(step, "the refusal is an alert that names the person", got, got)


def rule():
    step = STEPS[3][1]
    record(step, "a rule changed in the console", "Nobody changes one here" in str(GOT["edit"]), GOT["edit"])
    got = wait(lambda: alert("Rule changed outside the repository", BEGUN["all"], having="omar"))
    record(step, "the attempt is an alert that names the analyst", got, got)
    bad, good = soc("yara", "rule", "propose", "never-fires"), soc("yara", "rule", "propose", "sign-in-from-elsewhere")
    numbers = [str(p.get("pull request")) if isinstance(p, dict) else "0" for p in (bad, good)]
    seen = [wait(lambda n=n: (r := soc("omar", "rule", "review", n)) and isinstance(r, dict) and r["pipeline"] and r, seconds=60) or {} for n in numbers]
    soc("omar", "rule", "approve", numbers[0])
    merged = soc("omar", "rule", "merge", numbers[0])
    record(step, "a rule that stays silent on its recorded attack can't go live, approved or not", "failure" in str(seen[0].get("pipeline")) and "refused" in str(merged), f"{seen[0]} {merged}", "success" in str(seen[1].get("pipeline")))
    own = soc("yara", "rule", "approve", numbers[1])
    alone = soc("yara", "rule", "merge", numbers[1])
    record(step, "the author approves a rule of their own, and then merges it alone", "refused (422)" in str(own) and "refused" in str(alone), f"{own} {alone}")
    soc("omar", "rule", "approve", numbers[1])
    merged = soc("yara", "rule", "merge", numbers[1])
    live = wait(lambda: json.loads((E / "register.json").read_text()).get("sign-in-from-elsewhere", {}).get("tested", "") > BEGUN["all"], seconds=240)   # new detectors take about a minute to look, and longer on a busy machine
    record(step, "with a passed test and a second person the rule goes live by itself", isinstance(merged, dict) and live, f"{seen[1]} {merged}")
    engine = docker("inspect", "-f", "{{(index .NetworkSettings.Networks \"osa\").IPAddress}}", "osa-soc-indexer-1")
    reach = f"nc -z -w 3 {engine} 9200 && echo open || echo closed"
    direct, own = docker("run", "--rm", "--network", "osa-security", "osa-monitor:lab", "sh", "-c", reach), docker("exec", "osa-sp-031-rules-pipeline-1", "sh", "-c", reach)
    record(step, "the analysts' zone has no way to the detection engine itself", direct == "closed", direct, own == "open")
    watching = lambda: inside("rules-pipeline", "sys.path.insert(0, '/soc')\nimport load\nprint(sorted(load.detectors().items()))")
    before, shown = watching(), run("bash", str(TOP / "lab"), "soc")
    record(step, "./lab soc opens the console and leaves the rules as the pipeline loaded them", before == (after := watching()), f"{before} {after}", "detector" in before and "localhost:8443" in shown)


def enable():
    step = STEPS[4][1]
    got = wait(lambda: [r for r in lines("events.jsonl") if r["host"] == "billing" and NEW in r["message"]], seconds=60)
    made = next((r for r in got if r["program"] == "doas"), {})
    door = next((r for r in reversed(lines("events.jsonl")) if r["host"] == "billing" and "Accepted publickey for mei" in r["message"]), {})
    record(step, "a new account on a server: who made it, as whom, and when in UTC, within a minute", "mei ran command useradd" in made.get("message", "") and made["time"].endswith("Z") and age(made["arrived"]) - age(made["time"]) < 60, made, NEW in GOT["user"])
    record(step, "the sign-in before it has the address that Mei came from", f" from {os.environ['LAB_NET']}.50." in door.get("message", ""), door)


def send_and_silent():
    """The link of one machine goes down, and the agent of another stops. Both for a little longer than the lab's hour."""
    step, quiet, start = STEPS[5][1], STEPS[7][1], now()
    firewall("insert", "rule", "inet", "lab", "forward", "ip", "saddr", f"{os.environ['LAB_NET']}.20.100", "tcp", "dport", "24224", "counter", "drop", "comment", "the-link-is-down")
    docker("stop", "osa-sp-031-laptop-2-log-1")
    for n in range(10):
        docker("exec", "osa-sp-031-billing-1", "logger", "-t", "payments", f"{RUN} payment {n}")
        time.sleep(4.5)
    docker("restart", "-t", "2", "osa-sp-031-collector-1")   # the connection dies with it, as it does by itself after a quarter of an hour. What the machine had sent into it was never confirmed
    early = sum(RUN in r["message"] for r in lines("events.jsonl") if r["program"] == "payments")
    handle = re.search(r'the-link-is-down" # handle (\d+)', firewall("-a", "list", "chain", "inet", "lab", "forward"))
    firewall("delete", "rule", "inet", "lab", "forward", "handle", handle[1])
    docker("start", "osa-sp-031-laptop-2-log-1")
    back = now()
    got = wait(lambda: (x := [r for r in lines("events.jsonl") if r["program"] == "payments" and RUN in r["message"]]) and len({r["message"] for r in x}) == 10 and x, seconds=60) or []
    waited = max((age(r["arrived"]) - age(r["time"]) for r in got), default=0)
    record(step, "ten records while the link was down and the collector started again all arrive afterwards, each with its original time", len(got) >= 10 and all(r["time"] < back for r in got) and waited > 30, f"{len(got)} records, the oldest {waited:.0f} s late", early == 0)
    plain = docker("run", "--rm", "--network", "osa-users", "-v", f"{LAB}/network/hosts:/etc/hosts:ro", "-v", f"{L}/lab:/lab:ro", "osa-monitor:lab", "sh", "-c", "nc -z -w 3 collector.osa.test 24224 && echo open || echo closed")
    record(step, "another machine in the laptop's zone has no way to the collector", plain == "closed", plain, bool(got))
    bare = inside("arrivals", "import socket, ssl\nc = ssl.create_default_context(cafile='/lab/ca.pem')\ntry:\n    s = c.wrap_socket(socket.create_connection(('collector.osa.test', 24224), 5), server_hostname='collector.osa.test')\n    s.settimeout(5); s.sendall(b'x' * 64); print('let in' if s.recv(10) else 'ended')\nexcept OSError as e:\n    print('refused', e)\n")
    record(step, "a sender without a certificate", "refused" in bare or "ended" in bare, bare, bool(got))
    for machine, owner in (("laptop-2", "ana"), ("billing", "ravi")):
        found = wait(lambda m=machine: alert("Log source silent", start, m))
        record(quiet, f"{machine} goes quiet, and the alert names the machine and its owner", found and owner in found["message"], found)


def archived():
    step, tamper = STEPS[6][1], GOT["tamper"]
    record(step, "the archive's own administrator deletes a record", tamper.get("delete") == 403, tamper, tamper.get("still there") == 200)
    record(step, "and shortens its lock", tamper.get("shorten") == 403, tamper, tamper.get("still there") == 200)
    got = wait(lambda: alert("Log archive tampered with", BEGUN["all"], having="s3_"))
    record(step, "both attempts are an alert", got, got)
    keeper(f"print(keeper.call('PUT', '/logs/test/{RUN}.jsonl', body=b'{{}}')[0])")
    wait(lambda: f"test/{RUN}.jsonl" in (E / "digests.json").read_text(), seconds=60)
    file = L / f"archive/data/buckets/logs/test/{RUN}.jsonl"
    run("sudo", "sh", "-c", f"echo changed > {file}")
    got = wait(lambda: [r for r in lines("events.jsonl") if r.get("event") == "archive-changed" and RUN in r["message"]], seconds=70)
    record(step, "a record that changed on the disk itself no longer fits its digest, and that is an alert too", got and wait(lambda: alert("Log archive tampered with", BEGUN["all"], having=RUN)), got, file.exists())


def detect():
    step = STEPS[8][1]
    got = wait(lambda: alert("Administrator rights given", BEGUN["all"], "billing", NEW))
    record(step, "a new administrator without a ticket: one alert, with the account and who made it", got and "mei ran command" in got["message"] and sum(NEW in a["message"] for a in alerts()) == 1, got)
    at("mei", "ssh", "billing.osa.test", f"doas gpasswd -d {NEW} wheel; doas userdel {NEW}")
    GOT["admin"] = got or {}
    ticket, start = soc("mei", "change", "laptop-2", "5", "accounts", "a", "second", "administrator"), now()
    soc("mei", "change", "billing", "5", "accounts", "nothing", "that", "reads", "passwords")
    broken = at("mei", "python", "-B", "-c", BROKEN)
    at("mei", "ssh", "laptop-2.osa.test", "doas usermod -aG wheel nobody; doas gpasswd -d nobody wheel")
    at("mei", "ssh", "billing.osa.test", "doas cat /etc/shadow > /tmp/loot; rm /tmp/loot")
    planned = wait(lambda: alert("Administrator rights given", start, "laptop-2"))
    record(step, "the same with a ticket closes itself and calls nobody", planned and planned["decision"] and planned["decision"]["text"] == f"planned: {ticket['id']}" and not planned.get("paged"), planned, bool(got))
    other = wait(lambda: alert("Password file read with administrator rights", start, "billing"))
    covers = [c for c in soc("omar", "changes") if c["machine"] == "billing" and c["kind"] == "accounts" and c["until"] > now()]
    record(step, "a ticket for the accounts doesn't cover reading the password file", other and not other["planned"] and other["paged"], other, bool(planned and covers))
    record(step, "a planned change that nobody could read is turned away, and the alerts go on", broken.split() == ["400"] * 3 and other, broken, bool(ticket.get("id")))


def enrich():
    step, got = STEPS[9][1], GOT["admin"]
    record(step, "the alert has the owner, the importance, the account's rights and the open flaws", got.get("owner") == "ravi" and got.get("vital") is True and "administrator" in got.get("accounts", {}).get("mei", "") and got.get("open flaws"), got)
    linked = [a for a in alerts() if a["machine"] == "billing" and a["linked"]]
    record(step, "a later alert on the same machine points to the earlier ones", linked, linked[-1:] and linked[-1]["linked"])


def order():
    step, got = STEPS[10][1], GOT["automation"]
    record(step, "the automation runs a script on a laptop", str(got.get("run")).startswith("403"), got, "saved" in str(got.get("state")))
    record(step, "the automation isolates a server that is vital", str(got.get("isolate")).startswith("403"), got, "saved" in str(got.get("state")))
    logged = [o for o in lines("orders.jsonl") if o["who"] == "automation" and not o["done"] and o["time"] >= BEGUN["all"]]
    record(step, "both refusals are on record, and are alerts", len(logged) >= 2 and wait(lambda: alert("Order to the isolation controls refused", BEGUN["all"], having="automation")), logged)
    record(step, "a person can't isolate it alone either", "billing is vital" in str(GOT["vital"]), GOT["vital"])
    usual = (L / "list/allowed.json").read_text()
    sign_list(usual.replace('"isolations an hour": 5', '"isolations an hour": 0'))
    over = said(inside("automation", "try:\n    print(json.dumps(program_call('https://isolation.osa.test:8443/isolate', 'POST', {'machine': 'laptop-2'})))\nexcept No as no:\n    print(json.dumps({'code': no.code, 'why': no.why}))\n"))
    sign_list(usual)
    record(step, "one isolation more than the list allows in an hour", over.get("code") == 429, over, "saved" in str(got.get("state")))
    code = """
seen = []
for n in range(2):
    try:
        program_call("https://isolation.osa.test:8443/isolate", "POST", {"machine": "nowhere"})
    except No as no:
        seen.append(no.code)
print(json.dumps({"codes": seen}))
"""
    record(step, "a machine that isn't in the inventory", said(inside("automation", code)).get("codes") == [404] * 2, "")


def isolate():
    step, start = STEPS[11][1], now()
    held = subprocess.Popen(["bash", str(TOP / "base/desk.sh"), str(HERE), "mei", "ssh", "-o", "ServerAliveInterval=3", "-o", "ServerAliveCountMax=3", "laptop-2.osa.test", "for i in $(seq 200); do echo here; sleep 1; done"],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, text=True)
    time.sleep(3)
    before = at("mei", "ssh", "-o", "ConnectTimeout=5", "laptop-2.osa.test", "echo reached")
    usual = (L / "list/allowed.json").read_text()
    sign_list(usual.replace('"isolations an hour": 5', '"isolations an hour": 50'))   # an earlier run, or another lab's AI, may have used up the hour's five
    try:
        ran = at("ana", "ssh", "laptop-2.osa.test", "doas cat /etc/shadow > /tmp/loot && echo taken; rm /tmp/loot").startswith("taken")   # Atomic Red Team, T1003.008 test 1, with its clean-up
        done = wait(lambda: (a := alert("Password file read with administrator rights", start, "laptop-2")) and a["actions"] and a) or {}
    finally:
        sign_list(usual)
    orders = [o for o in lines("orders.jsonl") if o["machine"] == "laptop-2" and o["who"] == "automation" and o["done"] and o["time"] >= start]
    names = [o["order"] for o in orders]
    record(step, "a harmless attack test: the state is saved first, and then the laptop is cut off", names == ["state", "isolate"], orders, ran)
    saved = json.loads((E / "state" / orders[0]["answer"]["saved"]).read_text()) if orders and names[0] == "state" else {}
    record(step, "the saved lists have the processes, the open connections and who was signed in", saved.get("processes") and saved.get("connections") and "mei" in saved.get("signed in", []), {k: len(v) for k, v in saved.items() if isinstance(v, list)})
    after = at("mei", "ssh", "-o", "ConnectTimeout=5", "laptop-2.osa.test", "echo reached")
    record(step, "a new connection to the laptop", "reached" not in after, after, before.startswith("reached"))
    try:
        ended = held.wait(timeout=40) != 0
    except subprocess.TimeoutExpired:
        held.kill()
        ended = False
    record(step, "a session that was open before ends as well", ended, "ended" if ended else "still open", before.startswith("reached"))
    record(step, "the isolation controls still reach it", "saved" in str(soc("omar", "state", "laptop-2")), "")
    alone = said(inside("automation", "try:\n    print(json.dumps(program_call('https://isolation.osa.test:8443/release', 'POST', {'machine': 'laptop-2'})))\nexcept No as no:\n    print(json.dumps({'why': no.why}))\n"))
    soc("omar", "release", "laptop-2", "looked", "at", "by", "omar")
    freed = wait(lambda: at("mei", "ssh", "-o", "ConnectTimeout=5", "laptop-2.osa.test", "echo reached").startswith("reached"), seconds=30)
    record(step, "only a person lets it back in", "let a program do this" in str(alone) and freed, {"a program": alone, "after Omar's release": "reached" if freed else "no way in"})
    GOT["laptop"] = done


def decide():
    step, got = STEPS[12][1], GOT["admin"]
    pages = [p for p in lines("pages.jsonl") if p["time"] >= BEGUN["all"] and p["text"].startswith((f"alert {got.get('id')}:", f"alert {got.get('id')} waits"))]
    first, second = ([p for p in pages if p["to"] == who] for who in ("omar", "yara"))
    record(step, "a high alert calls the analyst on duty at once", first and age(first[0]["time"]) - age(got["queued"]) < 10, first)
    record(step, "nobody answered for a minute, so the second person is called", wait(lambda: [p for p in lines("pages.jsonl") if p["to"] == "yara" and f"alert {got.get('id')} waits" in p["text"]], seconds=80), second)
    written = soc("omar", "decide", str(got.get("id")), "a", "test", "of", "the", "lab")
    kept = soc("omar", "alert", str(got.get("id")))
    record(step, "the decision has a name, a time and a reason", isinstance(kept, dict) and kept["decision"]["by"] == "omar" and kept["decision"]["text"] == "a test of the lab", written)


def handover():
    step, got = STEPS[13][1], GOT["laptop"]
    case = next((c for c in soc("omar", "cases") if c["case"] == got.get("case")), {})
    record(step, "a case within a minute, with the alert, the machine, the times and each action", case.get("alert") == got.get("id") and case.get("machine") == "laptop-2" and len(case.get("actions", [])) == 2 and age(case["opened"]) - age(got["queued"]) < 60, case)
    forged = said(inside("automation", "try:\n    print(json.dumps(program_call('https://cases.osa.test:8443/cases', 'POST', {'title': 'made up'})))\nexcept No as no:\n    print(json.dumps({'why': no.why}))\n"))
    record(step, "a case from another program, without the queue's signature", "the alert queue signed" in str(forged), forged, bool(case))


def hunt():
    step = STEPS[14][1]
    hidden = json.dumps({"time": "2026-12-27T02:14:07.000000Z", "host": "billing", "program": "sshd-session", "message": f"Accepted publickey for mei from 10.77.30.20 port 40112 ssh2: ED25519 SHA256:{RUN}"})
    copied = keeper(f"""
names = sorted(keeper.names(prefix='2'))[-5:]
for name in names:
    data = keeper.call("GET", f"/logs/{{name}}")[1]
    if name == names[2]:
        data += {hidden!r}.encode() + b"\\n"
    keeper.call("PUT", f"/copy/{RUN}/{{name}}", body=data)
print(len(names))
""")
    found = at("omar", "soc", "hunt", "^billing .*Accepted publickey", "--not", f"from {os.environ['LAB_NET']}.50.", "--in", "copy")
    record(step, "a sign-in hidden in a copy of the archive comes out of one question", RUN in found, found[-300:], copied.endswith("5"))
    whole = at("omar", "soc", "hunt", "^billing .*Accepted publickey")   # the archive itself, with the file that archived() changed on the disk
    record(step, "a damaged file doesn't stop the search, and the answer names it", " records" in whole and f"damaged in test/{RUN}.jsonl" in whole, whole[-300:])
    write = at("omar", "python", "-B", "-c", "import sys; sys.path.insert(0, '/'); from bucket import Archive; a = Archive('hunter', open('/hunter.key').read().strip()); print(a.call('GET', '/logs', {'list-type': '2'})[0], a.call('PUT', '/logs/x', body=b'x')[0])")
    record(step, "the key for a hunt reads and can't write", write == "200 403", write)
    record(step, "the search ended in a rule that is live now", "sign-in-from-elsewhere" in json.loads((E / "register.json").read_text()), "")


def failure():
    step, start = STEPS[15][1], now()
    before = [p for p in lines("platform.jsonl") if p["ringing"] and p["time"] >= BEGUN["all"]]
    docker("stop", "osa-soc-manager-1")
    at("mei", "ssh", "billing.osa.test", f"doas useradd {NEW}x && doas usermod -aG wheel {NEW}x")
    rang = wait(lambda: [p for p in lines("platform.jsonl") if p["ringing"] and p["time"] >= start], seconds=240)
    phone = (L / "phones/mei/messages").read_text() if (L / "phones/mei/messages").exists() else ""
    docker("start", "osa-soc-manager-1")
    record(step, "the detection engine stops, and Mei's phone rings by a route outside the platform", rang and rang[0]["text"] in phone, rang, not before)
    late = wait(lambda: alert("Administrator rights given", start, "billing", f"{NEW}x"), seconds=240)
    record(step, "what happened in between is still found when the engine is back", late, late)
    at("mei", "ssh", "billing.osa.test", f"doas gpasswd -d {NEW}x wheel; doas userdel {NEW}x")


def pile_up():
    """The program that takes the records in is away while a server writes a lot. The collector sends what it kept in a few large parcels."""
    many = 20_000
    there = lambda: len({r["message"].split(" of the pile")[0] for r in lines("events.jsonl") if f"{RUN} record " in r["message"]})
    docker("stop", "-t", "2", "osa-sp-031-arrivals-1")
    docker("exec", "osa-sp-031-billing-1", "sh", "-c", f"seq 1 {many} | sed 's/^/{RUN} record /; s/$/ of the pile, with as many words as a line in a log usually has/' | logger -t pile")
    time.sleep(15)
    early = there()
    docker("start", "osa-sp-031-arrivals-1")
    wait(lambda: there() == many, seconds=60)
    record(STEPS[5][1], f"{many:,} records that pile up while the receiver is away all arrive afterwards", there() == many, f"{there()} records", early == 0)


def main():
    begun = time.time()
    sys.path.insert(0, str(TOP / "soc"))
    from check import listening
    listening()
    guarded(begin)
    for test in (choose, limit, separate, enable, order, archived, rule, detect, enrich, send_and_silent, isolate, decide, handover, hunt, failure, pile_up):
        guarded(test)
    versions = {"wazuh": "5.0.0", "fluent bit": "5.2.2", "versity s3 gateway": "1.12.0", "gitea": "28.5.0", "spire": "1.17.0"}
    return finish(HERE, STEPS, versions, begun)


if __name__ == "__main__":
    sys.exit(print(json.dumps(said(keeper(TAMPER)))) if sys.argv[1:] == ["tamper"] else main())
