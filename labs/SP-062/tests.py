#!/usr/bin/env python3
"""Tries the fifteen steps of SP-062, each with the test the pattern gives for it. The people are made up, and each act is a fixed one. Run it with: lab test"""

import datetime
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
from results import LAB, finish, guarded, record  # noqa: E402

STEPS = [
    ("rank", "Identify the critical data", "A scan of laptops, mailboxes and other systems. The lab scans the team's folder"),
    ("join", "Screen new employees", "The checks themselves, which people do"),
    ("tell", "Tell staff what is recorded", "The impact assessment, and an agreement with staff representatives"),
    ("open", "Access data by job role", "A passkey, which SP-010's lab builds, and the look at every role each quarter"),
    ("ask", "Get approval for large exports", ""),
    ("share", "Share by an approved route", "Company sign-in for the partner. A certificate stands in for it"),
    ("check", "Check data before release", "Pictures, archives and encrypted files, which hide their text from the check, and a text that somebody has put into other words"),
    ("deliver", "Deliver to a named person", "A second factor for the recipient, and a page that lets nobody copy. The lab records that a link is for reading alone"),
    ("record", "Record each use of the data", ""),
    ("notice", "Detect unusual activity", ""),
    ("weigh", "Review the case with two people", ""),
    ("close", "Suspend the person's access", "Open sessions in other systems, which SP-010's lab ends, and an image of the device, which SP-036's lab makes"),
    ("recall", "Request deletion of the data", ""),
    ("shut", "Close all accounts that day", "Laptops, phones and tokens that come back, and the partner transfer itself, where the old secret would fail"),
    ("lookback", "Review the last 60 days", ""),
]
NAME = {ident: name for ident, name, _ in STEPS}
L, E = LAB / "sp-062", LAB / "evidence/sp-062"


def run(*args, timeout=120, text=None):
    try:
        out = subprocess.run(args, input=text or "", capture_output=True, text=True, timeout=timeout)
        return (out.stdout + out.stderr).strip()
    except subprocess.TimeoutExpired:
        return "timed out"


def at(who, *words):
    return run("bash", str(TOP / "base/desk.sh"), str(HERE), who, "data", *words)


def lines(name):
    file = E / name
    return [json.loads(x) for x in file.read_text().splitlines()] if file.exists() else []


def seen(who, act, **having):
    return [r for name in ("data/data.jsonl", "routes/routes.jsonl", "cases/cases.jsonl", "watch/watch.jsonl") for r in lines(name) if r["who"] == who and r["act"] == act and all(r.get(k) == v for k, v in having.items())]


def wait(ready, seconds=30):
    until = time.time() + seconds
    while time.time() < until:
        if got := ready():
            return got
        time.sleep(1)
    return ready()


def alerts(words, **having):
    return [r for r in lines("watch/alerts.jsonl") if words in r["alert"] and all(r.get(k) == v for k, v in having.items())]


def day(ahead=0):
    return (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=ahead)).strftime("%Y-%m-%d")


def number(said, word):
    found = re.search(rf'"{word}": (\d+)', said)
    return found[1] if found else "0"


def rank():
    step, sets = NAME["rank"], json.loads((HERE / "sets.json").read_text())
    shown = at("ana", "sets")
    five = [k for k, v in sets.items() if v["class"] == "critical"]
    record(step, "each of the five critical sets has a class, an owner and a place", len(five) == 5 and all(re.search(rf"^set {k}  class critical  owner \w+  where \S+", shown, re.M) for k in five), shown)
    clean = at("ines", "scan")
    at("dora", "folder", "notes-for-monday", "Buy milk\n" + at("dora", "open", "customers", "10-12"))
    found = at("ines", "scan")
    record(step, "the scan finds a copy that nobody has listed, in a file with an innocent name", "notes-for-monday" in found and '"customers": 3' in found, found, clean == "nothing")


def join():
    step, staff = NAME["join"], json.loads((HERE / "staff.json").read_text())
    before = at("zoe", "open", "customers", "1")
    at("hana", "join", "zoe", "service desk", day(-3))
    unsigned = at("zoe", "open", "customers", "1")
    signed = at("zoe", "notice", "sign")
    early = at("zoe", "open", "customers", "1")
    others = [at("paul", "allow", "zoe"), at("hana", "allow", "zoe")]
    agreed = at("ines", "allow", "zoe")
    record(step, "without the checks and without a signature the data stays shut", "finished the checks" in before and "signed the notice" in unsigned, [before, unsigned], "signed" in signed and "customers/1" in at("zoe", "open", "customers", "1"))
    record(step, "HR names the role, and the owner of the data agrees to it. Nobody else can", "ines owns customers" in early and all("403" in x for x in others), [early, *others], '"customers"' in agreed)
    own = at("hana", "join", "hana", "manager", day(-3))
    record(step, "nobody changes their own entry, HR included", "403" in own and "own entry" in own, own, '"case team"' in json.dumps(json.loads((L / "state/data/data.json").read_text())["staff"]["hana"]))
    recent = [s for s in staff.values() if s["checks"]]
    record(step, "for everybody else both dates come before the first day", len(recent) >= 5 and all(s["checks"] <= s["signed"] < s["began"] for s in recent), len(recent))


def tell():
    step = NAME["tell"]
    notice = json.loads(at("ana", "notice"))
    at("ana", "open", "designs", "1")
    shown = at("omar", "records", "designs")
    used = {r["act"] for f in ("data/data.jsonl", "routes/routes.jsonl", "cases/cases.jsonl", "watch/watch.jsonl") for r in lines(f)} | {json.loads(x)["act"] for x in (L / "history/history.jsonl").read_text().splitlines()}
    record(step, "after a day with every act in it, the kinds of record and the notice are the same list", used == set(notice["acts"]), sorted(used ^ set(notice["acts"])) or sorted(used))
    mine, hana = at("ana", "mine"), at("ravi", "mine")
    record(step, "each person can read what is recorded about them, what others did included, and nobody else's", "act open" in mine and "who ana" in mine and "who dora" not in mine and "who hana" in hana and "last day" in hana, [mine[-300:], hana[-300:]], seen("dora", "open"))
    record(step, "security operations see the use of a set with a sign for each person, and no name", "person " in shown and "act open" in shown and not re.search(r"\b(ana|ravi|dora|paul|ines)\b", shown), shown[-300:], seen("ana", "open", what="designs"))


def open_():
    step = NAME["open"]
    other = at("dora", "open", "designs", "1")
    record(step, "somebody in another role is refused, and learns whom to ask", "403" in other and "Ask ines" in other and seen("dora", "refused", what="designs"), other, "designs/1" in at("ana", "open", "designs", "1"))
    much = [at("ravi", "open", "source-code", "1-300"), at("ravi", "open", "designs", "1-150")]
    record(step, "there is a limit for one day", "400 records in one day" in much[1], much[1], "source-code/300" in much[0])


def ask():
    step = NAME["ask"]
    said = at("ana", "export", "designs", "1-40", "For the new catalogue")
    n = number(said, "waits for a manager")
    held = at("ana", "files")
    own = at("ana", "yes", n, "It's fine")
    small = at("ana", "export", "designs", "1-5")
    record(step, "an export above the limit waits, and the person can't approve it", n != "0" and held == "nothing" and "403" in own, [said, own], '"file"' in small)
    yes = at("paul", "yes", n, "Ana makes the catalogue")
    row = next(iter(seen("ana", "export", count=40)), {})
    record(step, "a manager says yes, and the record has the reason and the manager", '"state": "yes"' in yes and row.get("why") == "For the new catalogue" and row.get("approved by") == "paul", row)
    parts = [at("dora", "export", "customers", "30-49"), at("dora", "export", "customers", "50-51"), at("dora", "export", "customers", "50-51", "For the yearly letter")]
    record(step, "small exports add up. After twenty records in a day the next one waits as well", "need a reason" in parts[1] and "waits for a manager" in parts[2], parts, '"file"' in parts[0])
    n = number(at("ines", "export", "customers", "1-30", "For the yearly letter"), "waits for a manager")
    record(step, "nobody decides about their own export, a manager included", "403" in at("ines", "yes", n, "Mine"), at("ines", "yes", n, "Mine"), '"state": "no"' in at("paul", "no", n, "Use the letter tool"))


def share():
    step = NAME["share"]
    at("ana", "export", "designs", "50-52")
    silent = at("ana", "share", "last", "vera", "7")
    old = number(at("ana", "share", "last", "vera", "0", "Vera checks the sizes"), "link")
    new = number(at("ana", "share", "last", "vera", "7", "Vera checks the sizes"), "link")
    ended = at("vera", "get", old)
    good = at("vera", "get", new)
    record(step, "a link needs a reason, and the record of it has that reason", "Say why" in silent and seen("ana", "share", link=int(new), why="Vera checks the sizes"), silent, "designs/51" in good)
    record(step, "a link that has ended is refused", "this link has ended" in ended, ended, "designs/51" in good)
    code = run("docker", "run", "--rm", "-i", "--network", "osa-outside", "-u", f"{os.getuid()}:{os.getgid()}", "--cap-drop", "ALL", "-v", f"{LAB / 'network/hosts'}:/etc/hosts:ro", "-v", f"{L / 'lab'}:/lab:ro", "osa-datacare:lab", "python", "-B", "-", text=f"""
import sys; sys.path.insert(0, '/')
from common import *
try: print(program_call('https://routes.osa.test:8443/links/{new}', pair=None))
except No as no: print(no.code, no.why)""")
    record(step, "a current link without signing in is refused", code.startswith("401"), code, "designs/51" in good)
    long = at("ana", "share", "last", "vera", "90", "Vera checks the sizes")
    record(step, "nobody makes a link for longer than thirty days", "within thirty days" in long, long, "designs/51" in good)
    record(step, "each opening is in the records", seen("vera", "fetch", link=int(new)) and seen("vera", "refused", what=f"link {old}"), seen("vera", "fetch"))


def check():
    step = NAME["check"]
    at("ana", "export", "designs", "60-62")
    private = at("ana", "send", "last", "ana@private.labs.test", "To finish it at home")
    at("ana", "export", "brochure", "1-2")
    public = at("ana", "send", "last", "ana@private.labs.test")
    record(step, "a labelled file for a private address is stopped, and the message names the approved way", "403" in private and "The approved way" in private and seen("ana", "stopped"), private, "sent to" in public)
    pasted = at("dora", "paste", "chat@tool.labs.test", "Please make this shorter:\n" + at("dora", "open", "customers", "20-21"))
    changed = at("dora", "paste", "chat@tool.labs.test", "\n".join("* " + line.split(": ")[1].upper().replace("-", " ") + ";" for line in at("dora", "open", "customers", "22-23").splitlines()))
    record(step, "a copy in capitals, with other signs and without its numbers, is known as well", "403" in changed and len(seen("dora", "stopped", sets={"customers": 2})) >= 2, changed, "sent to" in at("dora", "paste", "chat@tool.labs.test", "Steel and oak, 12 pieces"))
    record(step, "the same data without a label, pasted into an AI tool, is known by its fingerprint", "403" in pasted and seen("dora", "stopped", sets={"customers": 2}), pasted, "sent to" in at("dora", "paste", "chat@tool.labs.test", "Please make this shorter: we are open on Saturdays"))
    partner = at("ana", "export", "news", "1-2") and at("ana", "send", "last", "vera@accountants.labs.test")
    record(step, "for a partner, a text for staff needs a reason", "Say why" in partner, partner, "sent to" in at("ana", "send", "last", "vera@accountants.labs.test", "Vera checks the figures in it"))
    mailed = json.loads((L / "state/outside/outside.json").read_text())["mail"]
    record(step, "nothing critical has reached a mailbox outside", mailed and not any(w in m["text"] for m in mailed for w in ("designs/", "customers/")), [m["to"] for m in mailed], mailed)


def deliver():
    step = NAME["deliver"]
    at("ana", "export", "designs", "70-71")
    n = number(at("ana", "share", "last", "vera", "3", "Vera checks the sizes"), "link")
    record(step, "Vera passes the link on, and the other person is refused", "somebody else" in at("tom", "get", n), at("tom", "get", n), "designs/70" in at("vera", "get", n))
    kept = at("vera", "get", n, "keep")
    m = number(at("ana", "share", "last", "vera", "3", "Vera checks the sizes", "copy"), "link")
    record(step, "a link is for reading, unless whoever made it allows a copy", "for reading" in kept, kept, "designs/70" in at("vera", "get", m, "keep"))


def store(code):
    """A few lines of Python in the security zone, with every account of the store at hand."""
    return run("docker", "run", "--rm", "-i", "--network", "osa-security", "-u", f"{os.getuid()}:{os.getgid()}", "--cap-drop", "ALL", "-v", f"{LAB / 'network/hosts'}:/etc/hosts:ro", "-v", f"{L / 'lab'}:/lab:ro", "-v", f"{L / 'store/accounts.json'}:/accounts.json:ro", "osa-datacare:lab", "python", "-B", "-", text="""
import json, re, sys
sys.path.insert(0, '/')
from s3 import Store
keys = json.load(open('/accounts.json'))
keeper, writer, reader, holder, sam = (Store(w, keys[w]) for w in ('keeper', 'writer', 'reader', 'holder', 'sam'))
""" + code)


def record_():
    step = NAME["record"]
    at("ana", "open", "designs", "99")
    out = store("""
rows = [(k, v, json.loads(reader.read(k, v)[1])) for k, v in list(reader.first('ana/').items())[-20:]]
name, version = next(((k, v) for k, v, r in rows if r['act'] == 'open' and r.get('records') == '99-99'), ('-', ''))
print(json.dumps({'found': name, 'the writer deletes it': writer.call('DELETE', '/activity/' + name)[0], 'the keeper deletes it': keeper.call('DELETE', '/activity/' + name, {'versionId': version})[0], 'version': bool(version), 'afterwards': reader.call('GET', '/activity/' + name)[0]}))""")
    got = json.loads(out.splitlines()[-1]) if out.endswith("}") else {}
    record(step, "a file is opened, and the store has it. Not even the store's administrator can delete that", got.get("found", "-") != "-" and got["version"] and got["the writer deletes it"] >= 400 and got["the keeper deletes it"] >= 400 and got["afterwards"] == 200, out)
    told = wait(lambda: alerts("tried to delete a record", who="keeper"), 20)
    record(step, "whoever tries to delete a record is named in an alert", told and alerts("tried to delete a record", who="writer"), told, not alerts("tried to delete a record", who="reader"))
    kept = at("sam", "store", "delete", "ana")
    record(step, "Sam looks after the store by name, and the store keeps the record", "the store keeps ana/" in kept, kept, "ana/" in at("sam", "store", "list", "ana"))
    over = store("""
k, v = list(reader.first('ana/').items())[-1]
before = reader.read(k, v)
said = [sam.call('DELETE', '/activity/' + k)[0], sam.call('PUT', '/activity/' + k, body=b'{"act": "nothing"}')[0]]
print(json.dumps({'Sam hides it, and writes over it': said, 'the newest text': keeper.call('GET', '/activity/' + k)[1].decode()[:40], 'still on the list': k in reader.names('ana/'), 'the first text stays': before[0] == 200 and reader.read(k, reader.first('ana/')[k]) == before}))""")
    got = json.loads(over.splitlines()[-1]) if over.endswith("}") else {}
    record(step, "Sam hides a record and writes over it. The first text stays, and the list still names it", got.get("still on the list") and got.get("the first text stays"), over, "nothing" in got.get("the newest text", ""))
    record(step, "whoever writes into the store by hand is named in an alert", wait(lambda: alerts("somebody else wrote", who="sam"), 20), alerts("somebody else wrote"), not alerts("somebody else wrote", who="writer"))
    run("docker", "stop", "-t", "1", "osa-sp-062-records-1")
    without = at("ana", "open", "designs", "98")
    run("docker", "start", "osa-sp-062-records-1")
    again = wait(lambda: "designs/98" in at("ana", "open", "designs", "98"), 30)
    record(step, "while nobody can record it, nobody can open it", "designs/98:" not in without, without, again)


def notice():
    step = NAME["notice"]
    calm = not alerts("far more records", who="dora")
    (L / "lab/hour").write_text("3\n")
    at("dora", "open", "customers", "101-180")
    told = wait(lambda: alerts("far more records than this role usually opens, and at night", who="dora"))
    (L / "lab/hour").write_text("10\n")
    record(step, "many records at night raise an alert that names the usual amount for the role", told and told[0]["records"] >= 80 and 5 < told[0]["usual"] < 30, told, calm)
    at("paul", "open", "customers", "310-315")
    record(step, "a customer who doesn't exist is among them, and nobody has a reason to open that one", wait(lambda: alerts("doesn't exist", who="paul")), alerts("doesn't exist"), not alerts("doesn't exist", who="ana"))
    record(step, "a stopped file raises an alert too", wait(lambda: alerts("stopped on its way out", who="ana")), alerts("stopped on its way out")[:1])


def new_case(who, why="A test of the case file"):
    return number(at("grace", "case", "new", who, why), "case")


def weigh():
    step, n = NAME["weigh"], new_case("dora", "Many records at night")
    at("hana", "case", n, "ask", "dora", "You opened eighty customers at night. What were you working on?")
    asked = at("dora", "questions")
    at("dora", "answer", "The yearly letter. Paul knows about it")
    empty = at("grace", "case", n, "propose", "suspend", "Many records", "")
    at("grace", "case", n, "propose", "close", "Paul confirms the letter", "Nothing was wrong")
    alone = at("grace", "case", n, "agree")
    second = at("june", "case", n, "agree")
    file = json.loads(at("hana", "case", n))
    one = file["decisions"][0]
    record(step, "one person alone decides nothing", "403" in alone and "somebody else" in alone, alone, '"state": "agreed"' in second)
    record(step, "the closed case shows two people, a reason, and why nothing milder would do", file["state"] == "closed" and {one["proposed by"], one["agreed by"]} == {"grace", "june"} and one["why"] and one["nothing milder"] and "why nothing milder" in empty, one)
    record(step, "the person is asked, and the answer lies in the file", "eighty customers" in asked and any("yearly letter" in x.get("says", "") for x in file["file"]), file["file"])
    n = new_case("dora", "Two ideas about one case")
    at("grace", "case", n, "propose", "suspend", "Many records", "A talk leaves the access open")
    at("hana", "case", n, "propose", "look-back", "One day says too little", "Nothing milder shows the days before")
    which, no = at("june", "case", n, "agree"), at("june", "case", n, "refuse", "1", "Too much for one busy day")
    yes = at("june", "case", n, "agree", "2")
    record(step, "two proposals wait, and a yes has to name one. The harsher one is refused, with the reason", "more than one proposal waits" in which and '"state": "refused"' in no and "suspended" not in at("dora", "open", "news", "1"), [which, no], '"action": "look-back"' in yes and '"state": "agreed"' in yes)
    about = number(at("omar", "case", "new", "grace", "An exercise about Grace"), "case")
    record(step, "a case about Grace is a case that Grace can't see, though Grace leads the others", "no such case" in at("grace", "case", about) and "who grace" not in at("grace", "case"), [at("grace", "case", about), at("grace", "case")[-200:]], '"who": "grace"' in at("hana", "case", about))
    told = store("""
names = list(sam.first('sealed/').items())
print(json.dumps([len(names), sorted({w for k, v in names for w in json.loads(sam.read(k, v)[1])}), sum('"act": "case"' in sam.read(k, v)[1].decode() for k, v in list(sam.first('').items())[-300:])]))""")
    got = json.loads(told.splitlines()[-1]) if told.endswith("]") else [0, [], 1]
    record(step, "Sam can read the whole store, and finds a fingerprint of each line about a case and no name", got[0] and got[1] == ["sha256", "time"] and got[2] == 0, told, seen("june", "case", about="dora"))
    boss = at("paul", "case")
    record(step, "a manager can't read a case, and Omar can't search for one person", "403" in boss and "needs a case" in at("omar", "records", "--who", "dora") and seen("omar", "refused", about="dora"), boss, "about" in at("omar", "case", "new", "dora", "Only to open it"))


def close():
    step, n, start = NAME["close"], new_case("ravi", "An exercise"), time.time_ns()
    before = at("ravi", "open", "designs", "5")
    at("ravi", "export", "designs", "6-7")
    link = number(at("ravi", "share", "last", "vera", "7", "Vera checks the sizes"), "link")
    early = at("vera", "get", link)
    at("grace", "case", n, "propose", "suspend", "An exercise", "This is what we practise")
    done = at("hana", "case", n, "agree")
    ended = time.time_ns()
    after = [at("ravi", "open", "source-code", "1"), at("ravi", "files"), at("ravi", "export", "designs", "8"), at("ravi", "send", "1", "vera@accountants.labs.test"), at("ravi", "share", "1", "vera", "7", "One more"), at("ravi", "folder", "notes", "designs"), at("ravi", "links")]
    stopped = at("vera", "get", link)
    record(step, "a link that this person made stops with the access", "isn't at work here" in stopped, stopped, "designs/6" in early)
    whole = at("grace", "case", n, "propose", "close", "Done", "Nothing milder")
    record(step, "nobody closes a case and forgets the person who is shut out", "still suspended" in whole, whole, '"state": "agreed"' in done)
    record(step, "the access ends at once, for the data and for every way out, and the person hears whom to talk to", all("suspended" in x and "Hana from HR" in x for x in after), after, "designs/5" in before)
    look = lambda: store(f"""
on = lambda k, v: holder.call('GET', '/activity/' + k, {{'legal-hold': '', 'versionId': v}})[1].decode().count('>ON<')
mine = [(int(k.split('/')[1].split('.')[0]), on(k, v)) for k, v in holder.first('ravi/').items() if int(k.split('/')[1].split('.')[0]) > {start}]   # this round's alone
print(json.dumps([sum(h for t, h in mine if t < {ended}), sum(1 for t, _ in mine if t < {ended}), sum(h for t, h in mine if t >= {ended}), sum(1 for t, _ in mine if t >= {ended}), on(*list(holder.first('zoe/').items())[-1])]))""")
    read = lambda text: json.loads(text.splitlines()[-1]) if text.endswith("]") else [0, 1, 0, 1, 1]
    wait(lambda: (n := read(look()))[2] == n[3], 15)   # the attempts after the suspension get theirs within seconds
    held = look(); got = read(held)
    record(step, "the records of this person are on hold, the attempts after the suspension too, and nobody else's", got[0] == got[1] > 0 and got[2] == got[3] > 0, [held, done[-120:]], got[4] == 0)
    at("grace", "case", n, "propose", "restore", "The exercise is over", "It ends here")
    at("june", "case", n, "agree")
    record(step, "two people give the access back", "suspended" not in at("ravi", "open", "news", "1") and "suspended" not in at("ravi", "files") and "designs/6" in at("vera", "get", link), at("ravi", "open", "news", "1"))
    m = new_case("omar", "An exercise with security operations")
    at("grace", "case", m, "propose", "suspend", "An exercise", "This is what we practise")
    at("hana", "case", m, "agree")
    shut_out = [at("omar", "alerts"), at("omar", "records", "designs"), at("omar", "case", "new", "ana", "A try")]
    at("grace", "case", m, "propose", "restore", "The exercise is over", "It ends here")
    at("june", "case", m, "agree")
    record(step, "somebody in security operations is no exception", all("403" in x for x in shut_out), shut_out, "403" not in at("omar", "alerts"))


def recall():
    step = NAME["recall"]
    at("ana", "export", "news", "5-6")
    at("ana", "send", "last", "someone@accountants.labs.test", "For the yearly report")
    box = lambda: [m["to"] for m in json.loads((L / "state/outside/outside.json").read_text())["mail"]]
    there = "someone@accountants.labs.test" in box()
    found = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    n = number(at("grace", "case", "new", "ana", "A file went to the wrong person", found), "case")
    at("grace", "case", n, "propose", "recall", "It was meant for Vera", "A call alone leaves no proof", "someone@accountants.labs.test")
    at("june", "case", n, "agree")
    got = json.loads(at("grace", "case", n))
    said = got["decisions"][0].get("result", {})
    left = datetime.datetime.fromisoformat(said.get("report by", "2000-01-01T00:00:00Z")) - datetime.datetime.fromisoformat(found)
    record(step, "the file holds the reply and a deadline that runs from the discovery, five hours before the case", "deleted 1 messages" in said.get("reply", "") and said.get("discovered") == found and left == datetime.timedelta(hours=72), said)
    record(step, "the copy outside is gone", "someone@accountants.labs.test" not in box(), box(), there)


def shut():
    step = NAME["shut"]
    early = at("mei", "shut", "zoe")
    at("hana", "leaves", "zoe", day(-1))
    late = wait(lambda: alerts("the account is open", who="zoe"), 80)
    before = at("zoe", "open", "customers", "2")
    at("zoe", "export", "customers", "3")
    link = number(at("zoe", "share", "last", "vera", "7", "Vera checks the address"), "link")
    lives = at("vera", "get", link)
    done = at("mei", "shut", "zoe")
    record(step, "a link that this person made ends with the account", "isn't at work here" in at("vera", "get", link), at("vera", "get", link), "customers/3" in lives)
    record(step, "somebody has left and the account is open. The weekly comparison finds it", late, late, "customers/2" in before)
    record(step, "the administrator closes the account and changes the secret that this person knew", "was closed" in at("zoe", "open", "customers", "2") and '"version 2"' in done, done, "customers/2" in before)
    record(step, "nobody's account is closed without HR's date", "409" in early and "403" in at("paul", "shut", "ana"), early, '"version 2"' in done)


def lookback():
    step = NAME["lookback"]
    at("hana", "leaves", "ravi", day(14))
    soon = at("mei", "shut", "ravi")
    record(step, "the account stays open until the last day, so that nobody is shut out without a case", "409" in soon and "the last day is" in soon, soon, '"closed"' in json.dumps(json.loads((L / "state/data/data.json").read_text())["staff"]["zoe"]))
    told = wait(lambda: alerts("Look back over sixty days", who="ravi"), 80)
    record(step, "HR writes down a last day, and the case team hears that a look back is due", told, told, not alerts("Look back over sixty days", who="ana"))
    n = new_case("ravi", "Ravi leaves, and had the designs")
    at("hana", "case", n, "propose", "look-back", "Ravi had critical data", "The list of sets alone says too little")
    at("june", "case", n, "agree")
    page = json.loads(at("grace", "case", n))["decisions"][0].get("result", {})
    most = page.get("most records in a day", [{}])
    record(step, "the page shows exports, mail and sticks over sixty days, and the days with the most", 55 <= page.get("goes back", 0) <= 60 and {"open", "export", "send", "usb"} <= set(page["by act"]) and any(0 < m["days ago"] <= 12 for m in most), page)
    record(step, "the search itself is in the records, with both names", any(r["change"] == "look-back" and r["proposed by"] == "hana" for r in seen("june", "case", about="ravi")), seen("june", "case", about="ravi")[-1:])


def main():
    begun = time.time()
    subprocess.run(["bash", str(HERE / "afresh.sh")], check=True)
    for test in (rank, join, open_, ask, share, check, deliver, record_, notice, weigh, close, recall, shut, lookback, tell):   # the notice comes last, when every kind of record has been made
        guarded(test)
    subprocess.run(["bash", str(HERE / "afresh.sh")], check=False)
    return finish(HERE, STEPS, {"versitygw": "1.12.0"}, begun)


if __name__ == "__main__":
    sys.exit(main())
