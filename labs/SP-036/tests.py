#!/usr/bin/env python3
"""Tries the sixteen steps of SP-036, each with the test the pattern gives for it. Run it with: lab test"""

import calendar
import hashlib
import json
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOP = HERE.parent.parent
sys.path.insert(0, str(TOP / "base"))
from results import LAB, finish, guarded, record  # noqa: E402

STEPS = [
    ("plan", "Write the response plan", "People who know the plan by heart"),
    ("practise", "Practise the response plan", "Real people, at night"),
    ("alert", "Open a case from an alert", ""),
    ("staff", "Report a suspected incident", "A phone line that a person answers"),
    ("separate", "Use a separate sign-in", "A FIDO2 key and a managed laptop. A key file stands in for both"),
    ("declare", "Declare the incident", "Two people who judge the same five stories for themselves. The lab shows that the plan's rule gives one answer"),
    ("order", "Order the isolation", ""),
    ("isolate", "Isolate systems and accounts", "An agent on each device, and filtering for a flood of traffic. The firewall stands between the zones, so a neighbour in the same zone still reaches the server"),
    ("preserve", "Preserve memory, then disks", "A copy of a whole machine's memory. Each program hands over its own here"),
    ("report", "Report within the legal deadline", "The forms of a real authority"),
    ("people", "Tell the people affected", "Signed email"),
    ("admit", "Admit the forensic firm", "A contract, and an analyst who comes tonight"),
    ("analyse", "Analyse a copy", ""),
    ("rebuild", "Rebuild from a clean image", "Data from a locked backup, which SP-056's lab restores"),
    ("reset", "Reset every exposed secret", "A Windows domain, whose krbtgt account is reset twice"),
    ("review", "Review and fix the causes", "The two weeks between"),
]
NAME = {ident: name for ident, name, _ in STEPS}
L, E, SEEN = LAB / "sp-036", LAB / "evidence/sp-036", {}


def run(*args, timeout=120, text=None):
    try:
        out = subprocess.run(args, input=text or "", capture_output=True, text=True, timeout=timeout)
        return (out.stdout + out.stderr).strip()
    except subprocess.TimeoutExpired:
        return "timed out"


def at(who, *words):
    return run("bash", str(TOP / "base/desk.sh"), str(HERE), who, "incident", *words)


def said(text):
    """What a command printed, as data. A refusal stays a text."""
    try:
        return json.loads(text)
    except ValueError:
        return {"refused": text}


def docker(word, *names):
    return run("docker", word, *(["-t", "1"] if word == "stop" else []), *(f"osa-sp-036-{n}-1" for n in names))


def script(zone, code, *mounts):
    """A few lines at a machine of that zone, for what no desk offers."""
    return run("docker", "run", "--rm", "-i", "--network", f"osa-{zone}", "-u", f"{os.getuid()}:{os.getgid()}", "--cap-drop", "ALL", "--tmpfs", "/tmp:mode=1777", "-v", f"{LAB / 'network/hosts'}:/etc/hosts:ro", "-v", f"{L / 'lab'}:/lab:ro",
               *(x for m in mounts for x in ("-v", m)), "-w", "/", "osa-incident:lab", "python", "-B", "-", text=code)


def lines(name):
    return [json.loads(x) for x in (E / f"{name}.jsonl").read_text().splitlines()]


def alerts(after, words, **having):
    return [r for r in lines("alerts") if r["time"] >= after and words in r["alert"] and all(r.get(k) == v for k, v in having.items())]


def wait(ready, seconds=40):
    until = time.time() + seconds
    while time.time() < until:
        if got := ready():
            return got
        time.sleep(1)
    return ready()


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def case(n=1):
    return said(at("omar", "case", str(n)))


def plan():
    vital, other = said(at("omar", "plan", "dispatch")), said(at("omar", "plan", "quotes"))
    who = vital["who may isolate it"]
    record(NAME["plan"], "the plan says who may isolate a vital system: the commander and a deputy, with two numbers each", set(who) == {"grace", "noor"} and all(len(p) == 2 for p in who.values()), vital, "omar" in other["who may isolate it"])


def alert():
    SEEN["price before"] = at("lea", "price")
    step, began = NAME["alert"], time.time()
    (L / "disks/quotes/programs/helper").write_text("a harmless line that stands in for a stranger's program\n")
    (L / "run/quotes/in-memory-1").write_text("helper was started from 203.0.113.66, with the account of quotes")
    got = wait(lambda: next((c for c in [case()] if c.get("systems") == ["quotes"]), None))
    took = time.time() - began
    forged = script("users", "from common import *\ntry:\n    print(program_call('https://incident-cases.osa.test:8444/alerts', 'POST', {'server': 'files', 'alert': 'forged', 'seen': stamp()}, pair=None))\nexcept No as no:\n    print(no.code, no.why)")
    record(step, "an alert opens a case within a minute, with the server and the time", got and took < 60 and got["signal"] and "nobody released" in got["title"], [round(took), got], "signature" in forged)


def staff():
    step, got = NAME["staff"], said(at("ana", "report", "I opened a strange attachment"))
    record(step, "whoever reports something odd gets a case number and an answer at once", got.get("case") == 2 and "keep the power on" in got.get("answer", ""), got)
    tried = said(script("users", """
import json
from common import *
word = open('/word').read().strip()
kept, out = program_call('https://company-signin.osa.test:8443/pass', 'POST', {'who': 'ana', 'password': word}, pair=None)['pass'], []
for url in ('https://incident-cases.osa.test:8444/cases/2', 'https://incident-cases.osa.test:8443/cases/2'):
    try: out.append(program_call(url, headers={'Authorization': kept}, pair=None, wait=5))
    except No as no: out.append(no.code)
    except OSError as error: out.append('shut')
print(json.dumps(out))""", f"{L / 'secrets/ana'}:/word:ro"))
    record(step, "the same person can't read the case, from an office computer and with a good pass of the company", isinstance(tried, list) and len(tried) == 2 and tried[0] == 404 and tried[1] in ("shut", 401, 403), tried, case(2).get("n") == 2)


def offline():
    """The company's sign-in is off for all of this."""
    works = "sent out" in at("ana", "use", "dispatch")
    docker("stop", "company-signin")
    lost = "sent out" not in at("ana", "use", "dispatch")
    at("grace", "call", "An exercise: the company's sign-in is off")
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(lambda who: at(who, "here"), ("noor", "june", "omar")))
    here = said(at("grace", "call"))["here"]
    record(NAME["practise"], "with the company's sign-in off, the commander, the deputy, the lawyer and the duty role are on one call", set(here) == {"grace", "noor", "june", "omar"}, here, works and lost)
    kept, cut = said(at("omar", "collect", "files", "1")), at("omar", "isolate", "files", "1", "An exercise")
    back = at("grace", "release", "files", "1", "The exercise is over")
    record(NAME["separate"], "with the company's sign-in off, the team still reads its cases, keeps evidence and isolates a server", case().get("n") == 1 and len(kept.get("items", [])) == 2 and '"cut off": "files"' in cut and '"back"' in back, [kept, cut, back], works and lost)
    docker("start", "company-signin")
    wait(lambda: "sent out" in at("ana", "use", "dispatch"))


def order():
    step, began = NAME["order"], now()
    everyday = at("nils", "isolate", "quotes", "1", "I am an administrator")
    told = wait(lambda: alerts(began, "without a pass", who="nils"), 10)
    vital = at("omar", "isolate", "dispatch", "1", "Just in case")
    unheard = at("grace", "isolate", "dispatch", "1", "Just in case")
    allowed = said(at("omar", "isolate", "quotes", "1", "A program that nobody released"))
    record(step, "an everyday administrator's account can't isolate anything, and security operations hear of the try", "403" in everyday and told, [everyday, told], allowed.get("cut off") == "quotes")
    record(step, "the duty role can't cut off a vital system, and the answer names who can", "403" in vital and "Grace or Noor" in vital, vital)
    record(step, "the commander can't either, before the owner has been heard", "409" in unheard and "Ines" in unheard, unheard)
    before = "sent out" in at("ana", "use", "dispatch")
    at("ines", "word", "1", "An exercise. Two minutes without dispatch do no harm")
    cut, during = said(at("grace", "isolate", "dispatch", "1", "An exercise")), at("ana", "use", "dispatch")
    back = at("grace", "release", "dispatch", "1", "The exercise is over")
    record(step, "once Ines has been heard, Grace cuts the vital system off, and lets it back in", cut.get("cut off") == "dispatch" and "sent out" not in during and '"back"' in back and wait(lambda: "sent out" in at("ana", "use", "dispatch"), 15), [cut, during], before)


def isolate():
    step = NAME["isolate"]
    page, inside = at("lea", "price"), script("admin", "import socket\ntry:\n    socket.create_connection(('quotes.osa.test', 8443), 4); print('open')\nexcept OSError as e:\n    print('shut', e)")
    look = said(at("omar", "look", "quotes", "1"))
    record(step, "nobody reaches the isolated server but the isolation controls", "no answer" in page and "shut" in inside and look.get("name") == "quotes", [page, inside, look], "12.40" in SEEN["price before"])
    docker("stop", "watcher")
    docker("start", "watcher")


def preserve():
    step, got = NAME["preserve"], said(at("omar", "collect", "quotes", "1")).get("items", [])
    record(step, "the memory is kept first, and then the disk, each with its hash, the collector and the time", [i["kind"] for i in got] == ["memory", "disk"] and all(len(i["sha256"]) == 64 and i["by"] == "omar" and i["collected"] for i in got), got)
    away = script("response", f"""
import json, re
from s3 import Store
name, keys = {got[1]['name']!r}, json.load(open('/accounts.json'))
keeper, collector = Store('keeper', keys['keeper']), Store('collector', keys['collector'])
version = re.search(r'<Key>' + re.escape(name) + r'</Key>.*?<VersionId>([^<]+)', keeper.call('GET', '/evidence', {{'versions': ''}})[1].decode(), re.S)
print(json.dumps({{'the keeper deletes it': keeper.call('DELETE', '/evidence/' + name, {{'versionId': version[1]}} if version else {{}})[0], 'version': bool(version), 'the collector reads it': collector.call('GET', '/evidence/' + name)[0],
                  'the collector deletes it': collector.call('DELETE', '/evidence/' + name)[0], 'it is still there': keeper.call('GET', '/evidence/' + name)[0]}}))
""", f"{L / 'store/accounts.json'}:/accounts.json:ro")
    a = said(away)
    record(step, "nobody can delete an item before its time, the store's own keeper included", a.get("version") and a["the keeper deletes it"] >= 400 and a["the collector deletes it"] >= 400 and a["it is still there"] == 200, away, a.get("the collector reads it", 200) >= 400)
    file = E / "case-1.jsonl"
    before, whole = said(at("omar", "check", "1")), file.read_text()
    file.write_text(whole.replace("nobody released", "nobody noticed", 1))
    after = said(at("omar", "check", "1"))
    rows, again = [json.loads(x) for x in whole.splitlines()], []
    for row in rows[:-1]:   # the whole record written again by somebody who knows how the hashes are made, without its last line
        row.pop("hash")
        row["before"] = again[-1]["hash"] if again else "the first line"
        row["hash"] = hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest()
        again.append(row)
    file.write_text("".join(json.dumps(r) + "\n" for r in again))
    short = said(at("omar", "check", "1"))
    file.write_text(whole)
    record(step, "a line of the case that somebody changes later stands out", after.get("unchanged") is False, after, before.get("unchanged") is True)
    record(step, "so does a record that somebody wrote again without its last line", short.get("unchanged") is False, short, said(at("omar", "check", "1")).get("unchanged") is True)
    mine = run("docker", "exec", "osa-sp-036-quotes-1", "sh", "-c", "ls /evidence; ls -d /evidence/case-1.jsonl")
    record(step, "a server of the company has no way to the team's records", "No such file" in mine and "alerts" not in mine, mine, file.exists())


def declare():
    stories = (["directory"], ["spreading", "vital"], ["vital"], ["personal"], [])
    judge = lambda who: [said(at(who, "assess", "1", *yes)).get("severity") for yes in stories]
    with ThreadPoolExecutor(2) as pool:
        omar, noor = pool.map(judge, ("omar", "noor"))
    record(NAME["declare"], "the plan's written criteria give each of five stories one severity, whoever applies them", omar == noor == [1, 1, 2, 3, 4], [omar, noor])


def report():
    step, began = NAME["report"], now()
    early = said(at("june", "duties", "2", "gdpr"))["duties"]["gdpr"]
    at("omar", "take", "2")
    time.sleep(4)   # so that the two moments of the law lie apart
    at("omar", "assess", "2", "personal")
    at("june", "duties", "2", "gdpr", "dora")
    sent = said(at("june", "send", "2", "dora"))
    whole = case(2)
    duties, other = whole["duties"], at("omar", "send", "2", "gdpr")
    got = next((r for r in reversed(lines("company/regulator/regulator")) if r["receipt"] == duties["dora"].get("receipt")), {})
    at_ = lambda text: calendar.timegm(time.strptime(text, "%Y-%m-%dT%H:%M:%SZ"))
    runs = {d: (at_(duties[d]["due"]) - at_(whole["classified"]), at_(duties[d]["due"]) - at_(whole["aware"])) for d in ("dora", "gdpr")}   # in seconds, and an hour has ten
    record(step, "the first report is out more than two hours before its deadline, and it says since when the company is aware", sent.get("duties", {}).get("dora", {}).get("hours to spare", 0) >= 2 and got.get("aware since") == whole["aware"], [sent.get("duties"), got], "due" in early and early["due"].startswith("runs once"))
    record(step, "each duty runs from the moment that its law names: four hours from the assessment, 72 from awareness", abs(runs["dora"][0] - 40) <= 1 and abs(runs["gdpr"][1] - 720) <= 1, [runs, duties], at_(whole["classified"]) - at_(whole["aware"]) >= 3)
    record(step, "nobody but the lawyer speaks for the company", "403" in other, other)
    at("omar", "take", "1")
    at("june", "duties", "1", "dora")
    told = wait(lambda: alerts(began, "a report is late", case=1), 60)
    half = alerts(began, "half of the time", case=1)
    record(step, "a report that nobody sends raises an alert, first at half of the time and then at its end", bool(told and half) and half[0]["time"] < told[0]["time"], [half, told])
    at("june", "send", "1", "dora")


def admit():
    step, stranger = NAME["admit"], at("felix", "case", "1")
    admitted = said(at("grace", "admit", "felix", "1", "2"))
    one, other = said(at("felix", "case", "1")), at("felix", "case", "2")
    record(step, "a named analyst signs in to one case, and to no other", one.get("n") == 1 and "403" in other, [admitted, other], "403" in stranger)
    record(step, "the team's messages stay with the team", "403" in at("felix", "read"), at("felix", "read"), "403" not in at("omar", "read"))
    record(step, "nobody but the commander admits a guest", "403" in at("omar", "admit", "felix", "2", "2"), at("omar", "admit", "felix", "2", "2"))


def analyse():
    step, time_line, memory = NAME["analyse"], said(at("felix", "timeline", "1", "disk")), said(at("felix", "open", "1", "memory"))
    record(step, "the copy tells when each file was written, and the stranger's program is among them", any("programs/helper" in x for x in time_line.get("written to, in UTC", [])), time_line)
    image = f"/work/{time_line['item'].replace('/', '_')}"
    count = lambda word: run("docker", "exec", "osa-sp-036-workspace-1", "grep", "-c", "-a", "-F", word, image).splitlines()[-1]
    record(step, "the memory has what the disk hasn't: where the program came from", "203.0.113.66" in json.dumps(memory) and count("203.0.113.66") == "0", [memory, count("203.0.113.66")], count("a harmless line that stands in") not in ("0", ""))
    log = said(at("felix", "open", "1", "disk", "log/calls.log"))
    record(step, "a file inside the image can be read", "GET /price" in log.get("text", ""), log)
    changed = said(at("felix", "alter", "1", "disk"))
    record(step, "the copy can't be written to, and afterwards the copy and the original still have the hash from the collection", changed.get("written") is False and changed.get("hash still matches") and len(changed.get("hash afterwards", {})) == 2, changed)
    name = time_line["item"].replace("/", "_")
    run("docker", "exec", "osa-sp-036-workspace-1", "sh", "-c", f"chmod 600 /work/{name}; printf x | dd of=/work/{name} bs=1 seek=5000 conv=notrunc 2>/dev/null")
    spoiled = at("felix", "timeline", "1", "disk")
    run("docker", "exec", "osa-sp-036-workspace-1", "rm", "-f", f"/work/{name}")
    record(step, "a copy with one byte changed fails its hash", "409" in spoiled and "isn't what was collected" in spoiled, spoiled)
    at("grace", "admit", "felix", "1", "0")
    time.sleep(1)
    record(NAME["admit"], "after the last hour the analyst is refused", "time is over" in at("felix", "case", "1"), at("felix", "case", "1"))


def people():
    down, words = at("lea", "price"), "The page with prices is off while we look into something. Your parcels go out as usual"
    other = at("omar", "tell", "1", "Nothing happened")
    at("june", "tell", "1", words)
    record(NAME["people"], "the company's own page is down, and the status page still answers, with the words that the lawyer approved", words in at("lea", "status") and "403" in other, [at("lea", "status"), other], "no answer" in down)


def rebuild():
    step = NAME["rebuild"]
    built = at("mei", "rebuild", "quotes", "1")
    clean = wait(lambda: "helper" not in json.dumps(said(at("omar", "look", "quotes", "1")).get("programs", {"helper": 1})), 30)
    shut = at("lea", "price")
    early = at("mei", "release", "quotes", "1", "It is ready")
    record(step, "the server is back on its release, and every program matches its hash", clean and '"rebuilt"' in built, built)
    freed = at("grace", "release", "quotes", "1", "Rebuilt, and Ines has tested it")
    record(step, "nobody reaches it before the commander has said so", "no answer" in shut and "403" in early, [shut, early], "12.40" in at("lea", "price") and '"back"' in freed)


def reset():
    old = {who: (L / "secrets" / who).read_text().strip() for who in ("ana", "dispatch")}
    ask = f"""
import json, sys
from common import *
at, old, out = 'https://company-signin.osa.test:8443/', {old!r}, {{}}
def go(what, f):
    try: out[what] = f() and 'works'
    except No as no: out[what] = no.code
kept = PASS
for who, word in old.items(): go(who, lambda: program_call(at + 'pass', 'POST', {{'who': who, 'password': word}}, pair=None)['pass'])
go('a pass from before', lambda: program_call(at + 'check', headers={{'Authorization': kept}}, pair=None))
print(json.dumps(out))"""
    kept = script("users", f"from common import *\nprint(program_call('https://company-signin.osa.test:8443/pass', 'POST', {{'who': 'ana', 'password': {old['ana']!r}}}, pair=None)['pass'])")
    before = said(script("users", ask.replace("PASS", repr(kept))))
    at("mei", "reset", "ana")
    at("mei", "reset", "dispatch")
    after = said(script("users", ask.replace("PASS", repr(kept))))
    record(NAME["reset"], "a password, a program's key and a pass from before the reset all fail", len(after) == 3 and set(after.values()) == {401}, after, len(before) == 3 and set(before.values()) == {"works"})
    record(NAME["reset"], "with the new password the work goes on", "sent out" in at("ana", "use", "dispatch"), at("ana", "use", "dispatch"))


def review():
    step, what = NAME["review"], "Let nobody but the release pipeline add a program to a server"
    at("grace", "action", "1", what)
    refused = at("grace", "close", "1", "All servers are back")
    record(step, "a case with an action that has no owner, no date and no test stays open", "409" in refused and "needs an owner, a date and a test" in refused, refused)
    at("grace", "action", "1", what, "mei", "2027-01-15", "Add a file by hand, and see it refused")
    closed = said(at("grace", "close", "1", "All servers are back"))
    record(step, "with all three the case closes, and the action stays on the list", closed.get("status") == "closed" and closed["actions"][0]["owner"] == "mei" and len(closed["actions"]) == 1, closed)


def main():
    begun = time.time()
    subprocess.run(["bash", str(HERE / "afresh.sh")], check=True)
    for test in (plan, alert, staff, offline, order, isolate, preserve, declare, report, admit, analyse, people, rebuild, reset, review):
        guarded(test)
    packages = dict(x.rsplit("-", 2)[0:2] for x in run("docker", "run", "--rm", "--entrypoint", "cat", "osa-incident:lab", "/packages.txt").splitlines() if x.count("-") > 1)
    versions = {"sleuthkit": packages.get("sleuthkit", "?"), "e2fsprogs": packages.get("e2fsprogs", "?"), "versitygw": "1.12.0"}
    subprocess.run(["bash", str(HERE / "afresh.sh")], check=False)
    return finish(HERE, STEPS, versions, begun)


if __name__ == "__main__":
    sys.exit(main())
