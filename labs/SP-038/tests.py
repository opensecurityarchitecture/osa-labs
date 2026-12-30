#!/usr/bin/env python3
"""Tries the sixteen steps of SP-038, each with the test the pattern gives for it. Run it with: lab test"""

import json
import subprocess
import sys
import tarfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOP = HERE.parent.parent
sys.path.insert(0, str(TOP / "base"))
from results import LAB, finish, guarded, record  # noqa: E402

STEPS = [
    ("list", "Record every system and owner", "Discovery through a cloud provider's interface and over every address, and a parts list for each system. The lab's scanner looks at a fixed set of addresses, and one of them is on no list"),
    ("times", "Set the fix times", ""),
    ("scan", "Scan every system for flaws", "A scanner with a public list of flaws. The lab has made-up ones"),
    ("feed", "Collect news of new flaws", "The real feeds, since a lab has no way out to the internet"),
    ("match", "Match flaws to systems", "Libraries inside a program, by its parts list. The lab matches whole packages"),
    ("rank", "Rank by exposure and attack", ""),
    ("alert", "Alert the on-call team", "A person who answers the page on a Sunday"),
    ("block", "Block the attack within minutes", ""),
    ("compromise", "Check for signs of compromise", "A copy of the memory. The lab copies the disk"),
    ("fetch", "Fetch the signed update", ""),
    ("approve", "Approve the rollout", "Sign-in with a passkey, which SP-010's lab builds"),
    ("fix", "Fix in stages, within hours", ""),
    ("rescan", "Rescan to prove the fix", ""),
    ("escalate", "Escalate at 24, 48 and 72 hours", "Three days. The test sets the opening time of a finding back"),
    ("exception", "Approve a time-limited exception", "The end of an exception after days. The test sets it back"),
    ("isolate", "Isolate unsupported systems", ""),
]
NAME = {ident: name for ident, name, _ in STEPS}
L, E = LAB / "sp-038", LAB / "evidence/sp-038"
STATE, FLAW, NEW, BEGAN = L / "state/findings/findings.json", "LAB-2026-0101", "LAB-2026-0103", time.time()


def run(*args, timeout=120):
    try:
        out = subprocess.run(args, input="", capture_output=True, text=True, timeout=timeout)
        return (out.stdout + out.stderr).strip()
    except subprocess.TimeoutExpired:
        return "timed out"


def at(who, *words):
    return run("bash", str(TOP / "base/desk.sh"), str(HERE), who, "patches", *words)


def lines(path):
    return [json.loads(x) for x in path.read_text().splitlines() if x] if path.exists() else []


def alerts(after, text, **having):
    return [r for r in lines(E / "alerts.jsonl") if r["time"] >= after and text in r.get("alert", "") and all(r.get(k) == v for k, v in having.items())]


def wait(ready, seconds=40):
    until = time.time() + seconds
    while time.time() < until:
        if got := ready():
            return got
        time.sleep(1)
    return ready()


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def state():
    return json.loads(STATE.read_text())


def finding(flaw, system):
    return state()["findings"].get(f"{flaw} {system}", {})


def runs(system):
    return (state()["systems"][system].get("running") or {}).get("lab-greeting")


def sees(system, version):
    """What the agent says that runs, and what the scanner saw."""
    one = state()["systems"][system]
    return (one.get("running") or {}).get("lab-greeting") == (one.get("seen") or {}).get("lab-greeting") == version


def copies(system):
    """The disk copies of this run."""
    return [c for c in sorted((E / "copies").glob(f"{system}-*.tar")) if c.stat().st_mtime >= BEGAN]


def news(name, change):
    """The feeds publish something. A real feed does this at any hour."""
    file = L / "news" / f"{name}.json"
    file.write_text(json.dumps(change(json.loads(file.read_text()))))


def set_back(change):
    """The platform's own clock can't be hurried, so the test moves a time in its records while it is stopped."""
    run("docker", "stop", "-t", "1", "osa-sp-038-findings-1")
    kept = state()
    change(kept)
    STATE.write_text(json.dumps(kept))
    run("docker", "start", "osa-sp-038-findings-1")


def listed():
    step, began = NAME["list"], now()
    known = all(state()["systems"][n]["owner"] for n in ("web-1", "app-1", "ring-1", "press"))
    run("docker", "start", "osa-sp-038-new-1-1")
    found = wait(lambda: alerts(began, "a system that nobody listed", system="new-1"), 60)
    record(step, "a server that nobody announced is on the list within minutes, and Mei can read the alert", found and "new-1" in at("mei", "alerts"), found, known)
    record(step, "it has no owner until somebody gives it one", not state()["systems"]["new-1"]["owner"] and "ines" in at("mei", "adopt", "new-1", "ines", "inside") and state()["systems"]["new-1"]["owner"] == "ines", state()["systems"]["new-1"])
    again = at("mei", "adopt", "web-1", "mei", "inside")
    record(step, "a system on the list keeps its owner and its place, whatever an administrator asks", "409" in again and state()["systems"]["web-1"]["exposure"] == "internet", again)
    lost = finding("FACTORY-PASSWORD", "new-1")
    record(NAME["scan"], "the scanner signs in to it with the password that it was sold with", lost.get("state") == "open", lost)


def times():
    step = NAME["times"]
    others = at("mei", "times", "now", "8")
    record(step, "only the security manager changes a fix time", "403" in others and '"now": 6' in at("grace", "times", "now", "6"), others)
    at("grace", "times", "now", "4")


def scan():
    step = NAME["scan"]
    old = finding(FLAW, "app-3")
    (L / "state/app-3/settings.json").write_text('{"password": "factory"}')
    found = wait(lambda: finding("FACTORY-PASSWORD", "app-3").get("state") == "open", 60)
    record(step, "an old package and a factory password on one server are both in the next scan", old.get("state") == "open" and found, [old, found], not finding("FACTORY-PASSWORD", "app-2"))
    (L / "state/app-3/settings.json").unlink()
    record(step, "with a new password the finding closes by itself", wait(lambda: finding("FACTORY-PASSWORD", "app-3").get("state") == "closed", 60), finding("FACTORY-PASSWORD", "app-3"))


def feed():
    step, began = NAME["feed"], time.time()
    before = "LAB-2026-0103" in at("mei", "news")
    news("flaws", lambda have: have + [{"id": "LAB-2026-0103", "package": "lab-greeting", "versions": ["1.4.0"], "mended": "1.5.0", "cvss": 9.8, "epss": 0.01, "exploit": True, "about": "Another made-up flaw, with a high score, a known way to use it and no attacks"}])
    found = wait(lambda: any(f["id"] == "LAB-2026-0103" for f in state()["flaws"]), 40)
    took = time.time() - began
    record(step, "a flaw that the feed publishes is on the platform within two hours, which last 20 seconds here", found and took < 25, f"{took:.0f} s", not before)


def match():
    step = NAME["match"]
    where = set(at("omar", "where", "lab-greeting", "1.4.0").split())
    want = {"web-1", "web-2", "app-1", "app-2", "app-3", "ring-1", "ring-2", "new-1"}
    record(step, "one search names every system that runs a version of a program", where == want, where, at("omar", "where", "lab-greeting", "9.9.9") == "nowhere")


def rank():
    began = now()
    order = lambda: [tuple(line.split("  ")[1:3]) for line in at("omar", "list").splitlines()]
    place = lambda rows, flaw, system: next((n for n, r in enumerate(rows) if r == (f"flaw {flaw}", f"system {system}")), 999)
    limits = lambda *pairs: [finding(f, s).get("limit") for f, s in pairs]
    wait(lambda: finding(NEW, "web-1").get("limit") == "now", 40)
    three = limits((NEW, "web-1"), (NEW, "app-1"), (FLAW, "app-1"), (FLAW, "web-1"))
    record(NAME["times"], "a serious flaw on the web, one inside that somebody can use, and a routine one get three limits: 4 hours, 48 hours, and 14 days inside or 5 on the web", three == ["now", "soon", "routine", "web"], three)
    quiet = order()
    control = place(quiet, NEW, "ring-1") < place(quiet, FLAW, "web-1") < 999   # before the news of the attack, the 9.8 on the test system comes first
    news("attacked", lambda have: [FLAW])
    wait(lambda: finding(FLAW, "web-1").get("limit") == finding(FLAW, "app-1").get("limit") == "now", 40)
    rows = order()
    record(NAME["rank"], "a 7.5 under attack on the website comes before a 9.8 on a test system", place(rows, FLAW, "web-1") < place(rows, NEW, "ring-1") < 999, rows[:6], control)
    under = limits((FLAW, "web-1"), (FLAW, "app-1"), (FLAW, "ring-1"))
    record(NAME["times"], "a flaw under attack has 4 hours on every system, inside as well", under == ["now"] * 3, under, three[2] == "routine")
    paged = wait(lambda: alerts(began, "a flaw that can't wait", system="web-1", flaw=FLAW), 20)
    record(NAME["alert"], "security operations are told at once, with the system, its owner and the time that is left", paged and paged[0]["to"] == "omar" and paged[0]["owner"] == "ravi" and paged[0]["due"], paged)


def block():
    step = NAME["block"]
    open_before = "made-up record" in at("lea", "greet", FLAW)
    at("omar", "block", FLAW, "Under attack since this morning")
    began = time.time()
    shut = wait(lambda: "403" in at("lea", "greet", FLAW), 30)
    record(step, "a harmless copy of the attack is stopped within minutes of the request for a rule", shut and time.time() - began < 30, f"{time.time() - began:.0f} s", open_before)
    record(step, "customers go on as before", "Good day, Lea" in at("lea", "greet", "Lea"), at("lea", "greet", "Lea"))
    record(step, "a rule that would stop ordinary calls is refused, and so is a rule from somebody else", "400" in at("omar", "block", "Lea", "Too short") and "403" in at("mei", "block", "another-word", "Not my work"), at("omar", "rules"))


def exception():
    step, n, inside = NAME["exception"], str(finding(FLAW, "web-2")["n"]), str(finding(FLAW, "app-1")["n"])
    why = "The website can't stop before the sale"
    long, bare = at("mei", "except", n, "200", FLAW, why), at("ines", "except", inside, "14", FLAW, why)
    asked = at("mei", "except", n, "14", FLAW, why)
    own = at("mei", "accept", "1")
    record(step, "an exception has a reason, a rule that blocks this attack and an end within 90 days", "400" in long and "waits for Paul" in asked, [long, asked])
    record(step, "a system that the web filter doesn't protect gets none", "400" in bare and "isn't behind the web filter" in bare, bare)
    accepted = at("paul", "accept", "1")
    record(step, "the risk owner approves it, and nobody else can", "403" in own and finding(FLAW, "web-2")["state"] == "accepted", [own, accepted])
    leans = at("omar", "unblock", FLAW)
    record(step, "the rule stays for as long as the exception leans on it", "409" in leans and "403" in at("lea", "greet", FLAW), leans)
    began = now()
    set_back(lambda s: s["exceptions"]["1"].update(ends=time.time() - 1))
    told = wait(lambda: alerts(began, "an exception is over", system="web-2"), 40)
    record(step, "on its last day the finding opens again, and the risk owner hears of it", told and told[0]["to"] == "paul" and finding(FLAW, "web-2")["state"] == "open", told)
    again = at("paul", "accept", "1")
    record(step, "nobody brings the old one back. Whoever needs it asks again", "409" in again and finding(FLAW, "web-2")["state"] == "open", again)


def escalate():
    step, key, late = NAME["escalate"], f"{FLAW} web-2", lambda since: alerts(since, "a finding is open after", system="web-2", flaw=FLAW)
    set_back(lambda s: s["findings"][key].update(opened=time.time(), told=[]))   # as if it had opened a moment ago
    time.sleep(1.1)
    began = now()
    time.sleep(4)
    early = late(began)
    set_back(lambda s: s["findings"][key].update(opened=time.time() - 73 * 10))
    told = wait(lambda: len(got := late(began)) == 3 and got, 40)
    record(step, "a finding with a limit of hours that stays open goes to three named people, after 24, 48 and 72 hours", told and len({r["to"] for r in told}) == 3, told, not early)


def fetch():
    step = NAME["fetch"]
    good, data = at("mei", "fetch", "1.5.0"), bytearray((L / "maker/lab-greeting-1.5.0.apk").read_bytes())
    data[-9] ^= 1
    (L / "maker/lab-greeting-1.5.2.apk").write_bytes(data)
    began = now()
    changed, other = at("mei", "fetch", "1.5.2"), at("mei", "fetch", "1.6.0")
    told = wait(lambda: len(got := alerts(began, "an update was refused")) == 2 and got, 20)
    record(step, "an update with one byte changed stays out, and security operations are told", "422" in changed and told, [changed, told], '"signature"' in good)
    record(step, "so does one with somebody else's signature", "UNTRUSTED" in other, other)


def last():
    return json.loads((L / "state/patch/patch.json").read_text())["rollouts"][-1]


def approve():
    step = NAME["approve"]
    at("mei", "fetch", "1.5.1")
    at("mei", "roll", "1.5.1", "The newest one")
    own, other = at("mei", "approve", "last"), at("grace", "approve", "last")
    record(step, "nobody sends an update to every system alone", "403" in own and "403" in other and last()["state"] == "waits for a second person", [own, other])
    record(step, "a second person lets it begin", '"approved by": "ines"' in at("ines", "approve", "last"), last())


def fix():
    step = NAME["fix"]
    stopped = wait(lambda: last()["state"].startswith("stopped") and last()["state"], 90)
    record(step, "an update that isn't well stops at the test systems", stopped and "stage test" in stopped, stopped)
    back = wait(lambda: runs("ring-1") == runs("ring-2") == "1.4.0", 40)
    record(step, "they go back to the version before, and no other system ever had it", back and not [r for r in lines(E / "rollouts.jsonl")[-12:] if r.get("version") == "1.5.1" and r.get("stage") in ("first", "all")], runs("ring-1"))
    extra, began = L / "state/web-1/root/usr/share/lab/extra.py", now()
    extra.write_text("# a harmless file that no package brought\n")
    (L / "state/app-3/no-restart").touch()   # its owner holds the restart back
    at("mei", "roll", "1.5.0", f"{FLAW} is under attack", "--copy")
    at("ines", "approve", "last")
    wait(lambda: last()["state"].startswith(("stopped", "done")), 200)
    stages = [r["stage"] for r in lines(E / "rollouts.jsonl") if r["time"] >= began and r.get("version") == "1.5.0" and "systems" in r]
    record(step, "a good one goes to the test systems, then to one real system, and then to the rest", stages == ["test", "first", "all"] and runs("web-1") == runs("web-2") == runs("app-1") == "1.5.0", [stages, last()])
    strange = wait(lambda: alerts(began, "a file that no package brought", system="web-1"), 20)
    kept, names, old = copies("web-1"), [], False
    if kept:
        with tarfile.open(kept[-1]) as tar:
            names, old = tar.getnames(), "1.4.0" in tar.extractfile("root/usr/share/lab/greeting.py").read().decode()
    record(NAME["compromise"], "the disk is copied before the fix, with the old program and the file that somebody left", old and any(n.endswith("extra.py") for n in names), names[-6:])
    record(NAME["compromise"], "a file that no package brought is reported, and the fix doesn't hide it", strange and state()["systems"]["web-1"]["strange"], strange)
    calls = []
    for copy in kept[-1:] + copies("web-2")[-1:]:   # the filter gives each call to one of the two
        with tarfile.open(copy) as tar:
            calls += [json.loads(x) for x in tar.extractfile("requests.jsonl").read().decode().splitlines()] if "requests.jsonl" in tar.getnames() else []
    used = [c for c in calls if c.get("name") == FLAW]
    record(NAME["compromise"], "the copies have the call that used the flaw before the rule stood", used, [used, len(calls)], len(calls) > len(used))


def rescan():
    step = NAME["rescan"]
    held = wait(lambda: "needs a restart" in finding(FLAW, "app-3").get("why", "") and finding(FLAW, "app-3"), 40)
    record(step, "an update without the restart leaves the finding open", held and held["state"] == "open", held, wait(lambda: finding(FLAW, "app-2").get("state") == "closed", 40))
    (L / "state/app-3/no-restart").unlink()
    (L / "state/app-3/restart").touch()
    record(step, "after the restart it closes, once the scanner has seen the new version as well, and nobody closed it by hand", wait(lambda: finding(FLAW, "app-3").get("state") == "closed", 60) and sees("app-3", "1.5.0"), finding(FLAW, "app-3"))
    run("docker", "stop", "-t", "1", "osa-sp-038-scanner-1")
    set_back(lambda s: (s["findings"][f"{FLAW} app-2"].update(state="open"), s["systems"]["app-2"].update(seen=None)))   # as if the scanner had never reached it
    time.sleep(10)
    alone = finding(FLAW, "app-2")["state"]
    run("docker", "start", "osa-sp-038-scanner-1")
    record(step, "the installer's own word closes nothing. The finding waits for the scanner", alone == "open", alone, wait(lambda: finding(FLAW, "app-2")["state"] == "closed", 60))
    at("omar", "unblock", FLAW)
    record(step, "without the web filter's rule the attack finds nothing", wait(lambda: "that isn't a name" in at("lea", "greet", FLAW), 20), at("lea", "greet", FLAW))


def isolate():
    step, press = NAME["isolate"], "osa-sp-038-press-1"
    sweep = """
import socket
from concurrent.futures import ThreadPoolExecutor
def knock(port):
    try: socket.create_connection(('press.osa.test', port), 3).close(); return port
    except OSError: return None
with ThreadPoolExecutor(400) as pool: print('open:', [p for p in pool.map(knock, [*range(1, 1025), 3389, 5900, 8443]) if p])"""
    found = run("docker", "run", "--rm", "--network", "osa-users", "--cap-drop", "ALL", "-v", f"{LAB / 'network/hosts'}:/etc/hosts:ro", "osa-patch:lab", "python", "-c", sweep)
    listens = run("docker", "exec", press, "python", "-c", "import socket; [socket.create_connection(('127.0.0.1', p), 3) for p in (22, 445)]; print('both listen')")
    record(step, "from an office computer the old system shows one open port of the 1,027 that were tried, and it's the listed one", found.endswith("open: [8443]"), found, listens == "both listen")
    way = "import socket\ntry: socket.create_connection(('{}', 8443), 4); print('open')\nexcept OSError as error: print('shut', error)"
    out = run("docker", "exec", press, "python", "-c", way.format("203.0.113.100"))
    record(step, "the old system has no way out to the internet", out.startswith("shut"), out, run("docker", "exec", press, "python", "-c", way.format("127.0.0.1")) == "open")


def main():
    begun = time.time()
    subprocess.run(["bash", str(HERE / "afresh.sh")], check=True)
    for test in (listed, times, scan, feed, match, rank, block, escalate, exception, fetch, approve, fix, rescan, isolate):
        guarded(test)
    versions = {"apk-tools": run("docker", "exec", "osa-sp-038-ring-1-1", "apk", "--version").split()[1].rstrip(","), "spire": "1.17.0"}
    subprocess.run(["bash", str(HERE / "afresh.sh")], check=False)
    return finish(HERE, STEPS, versions, begun)


if __name__ == "__main__":
    sys.exit(main())
