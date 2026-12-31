#!/usr/bin/env python3
"""Tries the twelve steps of SP-056, each with the test the pattern gives for it. Run it with: lab test"""

import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOP = HERE.parent.parent
sys.path[:0] = [str(TOP / "base")]
from results import LAB, finish, guarded, record  # noqa: E402

STEPS = [
    ("copy", "Back up data and settings", ""),
    ("pull", "Copy the backup to the vault", ""),
    ("lock", "Lock the copy for a set time", ""),
    ("alert", "Report changes to the copies", ""),
    ("prove", "Test that a copy restores", "The weekly sample by the clock. The lab restores when somebody asks"),
    ("open", "Open the vault with two people", "Hardware keys. The lab keeps each keeper's part in a file"),
    ("rebuild", "Rebuild company sign-in first", ""),
    ("build", "Build the servers from code", "An engineer who didn't write the code"),
    ("restore", "Restore a clean copy", ""),
    ("test", "Scan, patch and test", "Patches. The lab scans the copies and compares the code"),
    ("release", "Reconnect services one by one", ""),
    ("practise", "Rehearse the full recovery", "A yearly calendar, and a deputy who leads"),
]
NAME = {ident: name for ident, name, _ in STEPS}
L, NET = LAB / "sp-056", os.environ["LAB_NET"]
BEGUN, GOT = time.time(), {}
MARK, ROGUE = "OSA-LABS-HARMLESS-MARK-FOR-A-SCAN", "svc-update"
PLANTED = LAB / "sp-010/state/leave/holiday-calendar.txt"
SHOTS, AWAY = L / "data/backup/repository/snapshots", L / "data/backup/snapshots-away"
IMAGE, PEOPLE = "osa-recovery:lab", "osa-people:lab"


def run(*args, stdin=None, timeout=300, env=None):
    try:
        out = subprocess.run(args, input=stdin or "", capture_output=True, text=True, timeout=timeout, env={**os.environ, **(env or {})})
        return (out.stdout + out.stderr).strip()
    except subprocess.TimeoutExpired:
        return "timed out"


def at(who, *cmd, room=False, **more):
    return run("bash", str(TOP / "base/desk.sh"), str(HERE), who, *cmd, env={"ROOM": "1"} if room else None, **more)


def vault(who, *words, **more):
    """The answer of the command `vault`, or its words when it was refused."""
    text = at(who, "vault", *words, **more)
    try:
        return json.loads(text)
    except ValueError:
        return {"no": text[-400:]}


def put_back():
    """The snapshots that a test took away from the backup server."""
    for file in list(AWAY.iterdir()) if AWAY.exists() else []:
        file.rename(SHOTS / file.name)


def company(who, *words):
    """A desk of SP-010, in the company as it was."""
    return run("bash", str(TOP / "base/desk.sh"), str(TOP / "labs/SP-010"), who, "office", *words)


def box(name):
    return f"osa-sp-056-{name}-1"


def python(network, code, *mounts, image=IMAGE, hosts=LAB / "network/hosts", env=()):
    """A short program on a machine of its own in one zone."""
    return run("docker", "run", "--rm", "-i", "--network", network, "-u", f"{os.environ['LAB_UID']}:{os.environ['LAB_GID']}", "--tmpfs", "/tmp:mode=1777", "-v", f"{hosts}:/etc/hosts:ro", "-v", f"{L}/lab:/lab:ro",
               *(x for m in mounts for x in ("-v", m)), *(x for e in env for x in ("-e", e)), image, "python", "-B", "-", stdin="import sys\nsys.path.insert(0, '/')\n" + code)


def reach(service, *targets):
    """What one of the lab's own servers can reach: open, or no way."""
    code = f"""
import json, socket
def one(name, port):
    try:
        socket.create_connection((name, port), 3).close()
        return "open"
    except ConnectionRefusedError:
        return "refused"
    except OSError:
        return "no way"
print(json.dumps({{f"{{n}}:{{p}}": one(n, p) for n, p in {list(targets)!r}}}))
"""
    return json.loads(run("docker", "exec", "-i", box(service), "python", "-B", "-", stdin=code).splitlines()[-1])


def until(test, seconds=30, every=0.5):
    end = time.time() + seconds
    while True:
        got = test()
        if got or time.time() > end:
            return got
        time.sleep(every)


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def alerted(kind, since, seconds=25):
    """What Omar's phone shows, read as he reads it."""
    def look():
        rows = [json.loads(x) for x in at("omar", "vault", "alerts").splitlines() if x.startswith("{")]
        return next((r for r in rows if r["alert"] == kind and r["time"] >= since), None)
    return until(look, seconds, 1)


def times(**what):
    file = L / "settings/times.json"
    new = {**json.loads((HERE / "settings/times.json").read_text()), **what}
    file.write_text(json.dumps(new))   # in place, since the programs hold this very file


def store(code):
    """As the vault's own administrator, who holds the first account of the store."""
    return python("osa-recovery", "import json, re, time\nfrom s3 import Archive\nkeeper = Archive('keeper', json.load(open('/accounts.json'))['keeper'])\n" + code, f"{L}/vault/accounts.json:/accounts.json:ro")


def administrator(network, hosts, code):
    """With the key that ran the old sign-in service. An attacker who had production has it."""
    return python(network, "from keycloak import Client, Refused\nme = Client('setup', key='/setup/key.pem', realm='master')\ntry:\n" + "".join(f"    {x}\n" for x in code.splitlines()) + "except (Refused, OSError) as no:\n    print('refused:', str(no)[:200])\n",
                  f"{LAB}/sign-in/setup:/setup:ro", image=PEOPLE, hosts=hosts, env=("SIGN_IN=https://login.osa.test:8444",))


def prepare():
    """Ana has a passkey, a request for leave and the right to raise a claim. A stranger has added an account of their own to the directory, weeks ago."""
    PLANTED.unlink(missing_ok=True)   # what an earlier run may have left, if somebody stopped it
    put_back()
    times()
    run("docker", "start", "osa-sign-in-server-1", "osa-sign-in-door-1")
    vault("sol", "close")
    for who in ("ana", "paul"):
        said = until(lambda who=who: (t := company(who, "enrol")) and ("passkey is on this device" in t or "are as they were" in t) and t, 60, 2)   # new ones, or the ones from before
        if not said:
            raise RuntimeError(f"{who} has no passkey: {company(who, 'enrol')[-200:]}")
    GOT["leave"] = json.loads(company("ana", "do", "leave", "ask", "days=3", "why=before the attack"))["number"]
    company("ana", "ask", "expenses-raise", "a restore drill", "1")
    company("paul", "approve", "last")
    until(lambda: '"did"' in company("ana", "do", "expenses", "raise", "amount=12"), 40, 3)
    GOT["rogue"] = administrator("osa-admin", LAB / "network/hosts", f"print(me.admin('/users', 'POST', {{'username': '{ROGUE}', 'enabled': True, 'attributes': {{'kind': ['workload'], 'source': ['a mail'], 'owner': ['paul'], 'basis': ['none given']}}}}, fine=(409,)))")


def test_copy():
    step = NAME["copy"]
    made = vault("mei", "backup")
    GOT["backup"] = made
    got = vault("mei", "catalogue")
    have = got.get("services", {})
    record(step, "Every service, key, image list and line of code that production has is in the last backup", have and got["in production"] == sorted(have) and got["copied by nobody"] == [] and made.get("missed") == {},
           {k: got.get(k) for k in ("in production", "copied by nobody", "no")})
    record(step, "None is older than its recovery point objective", have and got["late"] == [] and all(r["minutes old"] <= r["rpo_minutes"] for r in have.values()), {n: r["minutes old"] for n, r in have.items()})
    record(step, "The backup has data, settings, keys, images and code, each with files in it", {r["kind"] for r in have.values()} == {"data", "settings", "keys and certificates", "list of images", "code"} and all(r["files"] for r in have.values()),
           {n: r["files"] for n, r in have.items()})
    running = run("docker", "ps", "--filter", "name=osa-sign-in", "--filter", "name=osa-sp-010", "--format", "{{.Names}} {{.Image}}").splitlines()
    kept = (L / "production/images/images.txt").read_text().splitlines()
    record(step, "The list of images names each one that runs now", sorted(running) == kept, set(running) ^ set(kept))
    run("docker", "pause", "osa-sp-056-app-agent-1")
    try:
        missed = vault("mei", "backup", timeout=400)
    finally:
        run("docker", "unpause", "osa-sp-056-app-agent-1")
    record(step, "A service that doesn't answer shows as missed, and its age goes on counting", "leave" in missed.get("missed", {}) and "directory" not in missed.get("missed", {}), missed.get("missed"))
    vault("mei", "backup")
    writes = run("docker", "exec", box("backup-agent"), "psql", "host=sign-in-db.osa.test dbname=keycloak user=backup sslmode=verify-full sslrootcert=/lab/ca.pem sslcert=/keys/db.pem sslkey=/keys/db-key.pem", "-Atc",
                 "select count(*) > 0 from user_entity", "-c", "delete from user_entity")
    record(step, "The account that reads the directory for the backup can't change it", "permission denied" in writes, writes, writes.startswith("t"))


def test_pull():
    step = NAME["pull"]
    took = vault("nia", "pull")
    targets = [("backup-vault.osa.test", 8443), ("vault-store.osa.test", 8443), ("vault-keys.osa.test", 8200)]
    tried = reach("backup-server", *targets, ("backup-agent.osa.test", 8443))
    works = tried.pop("backup-agent.osa.test:8443")
    record(step, "The backup server can't open a connection to the vault, its store or its keys", set(tried.values()) == {"no way"}, tried, works == "open")
    mei = at("mei", "python", "-B", "-c", "import socket\ntry:\n    socket.create_connection(('backup-vault.osa.test', 8443), 3)\n    print('open')\nexcept OSError as e:\n    print('no way', e)")
    record(step, "Nor can the administrators' zone", "no way" in mei, mei)
    pid = run("docker", "inspect", "-f", "{{.State.Pid}}", box("vault"))
    links = []
    for _ in range(12):   # a round takes well under a second, and comes every 30 seconds
        links.append(run("sudo", "nsenter", "-t", pid, "-n", "ss", "-tnH", "state", "established", "dst", f"{NET}.160.10"))
        time.sleep(0.5)
    moved = (L / "data/vault/transfers.jsonl").read_text().splitlines()
    record(step, "Between two transfers no connection is open", links.count("") >= 10, links, len(moved) >= 1)
    state = vault("sol", "state")
    points = vault("sol", "points")
    record(step, "The vault has the newest backup, with the time at which it arrived", took.get("no") is None and isinstance(points, list) and state.get("last") == points[-1] and points[-1]["snapshot"] in run("docker", "exec", box("backup-server"), "ls", "/data/repository/snapshots"), (state, took))
    since, false = now(), hashlib.sha256(f"{time.time()} a name of its own".encode()).hexdigest()   # the vault reports each name once
    fake = L / "data/backup/repository/data" / false[:2] / false
    fake.parent.mkdir(exist_ok=True)
    fake.write_text("not what its name says")
    try:
        vault("nia", "pull")
        told = alerted("copy-refused", since)
        held = false in (L / "data/vault/arrived.json").read_text()
    finally:
        fake.unlink()
    record(step, "A file that isn't what its name says stays out of the vault, and raises an alert", told and not held, told)


def test_lock():
    step, since = NAME["lock"], now()
    out = store("""
code, text, _ = keeper.call('GET', '/copies', {'versions': '', 'max-keys': '1000'})
key, version = next((k, v) for k, v in re.findall(r'<Key>([^<]+)</Key>.*?<VersionId>([^<]+)</VersionId>', text.decode(), re.S) if k.startswith('snapshots/'))
gone = keeper.call('DELETE', '/copies/' + key, {'versionId': version})
soon = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(time.time() + 2 * 86400))   # in two days: a date in the past is refused for being past, and would say nothing about the lock
less = keeper.call('PUT', '/copies/' + key, {'retention': '', 'versionId': version}, f'<Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Mode>COMPLIANCE</Mode><RetainUntilDate>{soon}</RetainUntilDate></Retention>'.encode())
held = keeper.call('GET', '/copies/' + key, {'retention': '', 'versionId': version})
still = keeper.call('GET', '/copies/' + key, {'versionId': version})
print(json.dumps({'delete': [gone[0], gone[1].decode()[-200:]], 'shorten': [less[0], less[1].decode()[-200:]], 'lock': held[1].decode()[-300:], 'still there': still[0]}))
""")
    got = json.loads(out.splitlines()[-1]) if "{" in out else {"no": out}
    record(step, "The vault's own administrator can't delete a copy before its time", got.get("delete", [0])[0] in (400, 403, 409) and got.get("still there") == 200, got)
    record(step, "Nor shorten the lock", got.get("shorten", [0])[0] == 403, got)
    until_ = (re.search(r"<RetainUntilDate>([^<]+)<", got.get("lock", "")) or [None, ""])[1]
    record(step, "The lock is in compliance mode, for fourteen days", "COMPLIANCE" in got.get("lock", "") and until_[:10] >= time.strftime("%Y-%m-%d", time.gmtime(time.time() + 13 * 86400)), got.get("lock"))
    told = alerted("vault-change-tried", since)
    record(step, "The attempt is on Omar's phone, with the store's answer", told, told)


def test_alert():
    step = NAME["alert"]
    run("docker", "stop", "-t", "5", "osa-sign-in-door-1", "osa-sign-in-server-1")
    GOT["sign-in off"] = True
    since = now()
    times(jobs="off", late_minutes=0.05, pull_seconds=2)
    try:
        told = alerted("backup-missed", since, 30)
    finally:
        times(pull_seconds=2)
    off = run("docker", "inspect", "-f", "{{.State.Running}}", "osa-sign-in-server-1", "osa-sign-in-door-1").split()
    record(step, "A backup that doesn't come raises an alert, while the company's sign-in is off", told, told, off == ["false", "false"])
    since, before = now(), len(vault("nia", "points"))
    AWAY.mkdir(exist_ok=True)
    for file in list(SHOTS.iterdir()):
        file.rename(AWAY / file.name)
    try:
        gone = alerted("copies-deleted-at-the-source", since, 30)
        after = len(vault("nia", "points"))
    finally:
        put_back()
        times()
    record(step, "Copies that are deleted at the source raise an alert, and the vault keeps its own", gone and after >= before > 0, (gone, before, after))


def test_open():
    """The company's sign-in is still off."""
    step, since = NAME["open"], now()
    one = vault("nia", "open")
    again = vault("nia", "open")
    closed = vault("nia", "send")
    record(step, "One keeper alone doesn't open the vault, and the same part twice counts once", one.get("open") is False and again.get("parts given") == 1 and "closed" in closed.get("no", ""), (one, again, closed))
    mei = vault("mei", "open")
    record(step, "Somebody who isn't a keeper has no part to give", "no part" in mei.get("no", ""), mei)
    two = vault("sol", "open")
    off = run("docker", "inspect", "-f", "{{.State.Running}}", "osa-sign-in-server-1")
    record(step, "Two keepers open it while the company's sign-in is off", two.get("open") is True and off == "false", (two, off))
    part, opened = alerted("vault-part-given", since), alerted("vault-opened", since)
    record(step, "Each part and the opening are on Omar's phone", part and opened, (part, opened))


def attack():
    """What the company went through. A copy is clean, the next one holds a planted file, and the last one is ruined, with a false time that makes it look old."""
    vault("mei", "backup")
    vault("nia", "pull")
    GOT["clean"] = vault("nia", "points")[-1]
    time.sleep(1.2)
    PLANTED.write_text(f"Holiday calendar\n{MARK}\n")
    vault("mei", "backup")
    vault("nia", "pull")
    GOT["planted"] = vault("nia", "points")[-1]
    out = run("docker", "exec", "-e", "RESTIC_REPOSITORY=/data/repository", "-e", "RESTIC_PASSWORD_FILE=/keys/repository.key", "-e", "RESTIC_CACHE_DIR=/tmp/cache", box("backup-server"), "sh", "-c",
              "mkdir -p /tmp/ruined && echo encrypted > /tmp/ruined/readme && restic backup -q --json --time '2026-01-01 00:00:00' --host production --tag whole /tmp/ruined | tail -1; ls /data/repository/snapshots | wc -l")
    vault("nia", "pull")
    GOT["ruined"] = (vault("nia", "points")[-1], out[-200:])


def checked():
    return until(lambda: (s := vault("mei", "room")) and (s.get("ready") or s.get("stopped")) and s, 120, 1) or {}


def test_test():
    step, since = NAME["test"], now()
    sent = vault("nia", "send", GOT["planted"]["arrived"])
    state = checked()
    GOT["first run"] = (sent, state)
    where = state.get("found", {})
    record(step, "The scan finds the harmless test file in the copy", any("holiday-calendar.txt" in x and "Harmless" in x for x in where.get("leave", [])) and list(where) == ["leave"], (where, sent))
    no = vault("mei", "build", "leave")
    record(step, "Nothing that holds it is built, so it can't be released", "Choose an earlier copy" in no.get("no", ""), no)
    told = alerted("found-in-a-copy", since)
    record(step, "The find is on Omar's phone", told, told)


def test_restore():
    step = NAME["restore"]
    sent = vault("nia", "send", GOT["clean"]["arrived"])
    state = checked()
    GOT["began"] = time.time()
    record(step, "Every file of the restored copy is older than the chosen time", state.get("ready") and state["newest file"] <= state["until"] == GOT["clean"]["arrived"] and state["snapshot"][:8] == GOT["clean"]["snapshot"], {k: state.get(k) for k in ("newest file", "until", "snapshot", "stopped")})
    ruined, _ = GOT["ruined"]
    there = run("docker", "exec", box("rebuild"), "sh", "-c", "ls /work/repository/snapshots")
    record(step, "A copy with a false time from January isn't among them, since it came to the vault later", ruined["snapshot"] not in there and GOT["clean"]["snapshot"] in there, (ruined, there[-200:]))
    record(step, "The planted file isn't in the copy, and the scan finds nothing", state.get("found") == {}, state.get("found"))
    checks = [x["what"] for x in state.get("line", [])]
    record(step, "Every file has the sum that was written down when it was copied, and the code is the approved code", "every file is as the catalogue says" in checks, checks)


def test_rebuild():
    step = NAME["rebuild"]
    early = vault("mei", "build", "leave")
    record(step, "No service is built before sign-in", "sign-in comes first" in early.get("no", ""), early)
    built = vault("mei", "build", "sign-in", timeout=500)
    state = vault("mei", "room")
    renewed = next((x for x in state.get("line", []) if x["what"].startswith("every key")), {})
    record(step, f"The directory and the sign-in service run in the clean room after {built.get('seconds')} seconds, from the copy alone", built.get("built") == "sign-in" and run("docker", "inspect", "-f", "{{.State.Running}}", "osa-sign-in-server-1") == "false", built)
    room = L / "room-hosts"
    old = administrator("osa-clean", room, "print('signed in', len(me.admin('/users?max=5')))")
    run("docker", "start", "osa-sign-in-server-1", "osa-sign-in-door-1")
    GOT.pop("sign-in off", None)
    control = until(lambda: "signed in" in (t := administrator("osa-admin", LAB / "network/hosts", "print('signed in', len(me.admin('/users?max=5')))")) and t, 120, 3)
    record(step, "The old administrator's key is refused there", "refused" in old and "signed in" not in old, old, bool(control))
    record(step, "The account that a stranger had added has no HR record, so it's closed", ROGUE in state.get("without a record", []), (state.get("without a record"), GOT["rogue"]))
    record(step, "The signing keys, the applications' keys and the administrators' passkeys are new", renewed.get("signing_keys") == 2 and renewed.get("applications") == 2 and "idris" in renewed.get("administrators", []), renewed)
    app = python("osa-clean", "from keycloak import Client, Refused\ntry:\n    Client('leave', key='/keys/key.pem').bearer()\n    print('signed in')\nexcept Refused as no:\n    print('refused:', no.text[:160])\n",
                 f"{LAB}/sp-010/keys/leave:/keys:ro", image=PEOPLE, hosts=room, env=("SIGN_IN=https://login.osa.test:8443",))
    record(step, "The leave system's old key is refused there too", "refused" in app and "invalid" in app.lower(), app)


def test_build():
    step = NAME["build"]
    done = [vault("mei", "build", name) for name in ("leave", "expenses")]
    record(step, "One command builds each service from the code in the vault, and nothing is done by hand", all(d.get("by hand") == "nothing" for d in done), done)
    record(step, "Each server started from a signed list", all("starts" in run("docker", "logs", "--tail", "20", box(f"clean-{n}")) for n in ("leave", "expenses")), run("docker", "logs", "--tail", "3", box("clean-leave")))
    code = L / "servers/expenses/code/app.py"
    was = code.read_bytes()
    code.write_bytes(was + b"\n# one line more\n")
    try:
        run("docker", "restart", "-t", "3", box("clean-expenses"))
        no = until(lambda: "refused: not as the list says" in (t := run("docker", "logs", "--tail", "3", box("clean-expenses"))) and t, 20)
    finally:
        code.write_bytes(was)
    back = until(lambda: "is ready" in run("docker", "logs", "--tail", "2", box("clean-expenses")), 30)
    record(step, "A server whose code was changed after the signature doesn't start", no, no, bool(back))


def test_prove():
    step = NAME["prove"]
    early = vault("paul", "passed", "leave")
    record(step, "Paul can't say that a service works before one of its users has opened it", "own record doesn't show" in early.get("no", ""), early)
    seen = at("ana", "office", "open", "leave", "/mine", room=True)
    record(step, "In the clean room Ana signs in with her own passkey and finds her request from before the attack", "before the attack" in seen and f'"number": {GOT["leave"]}' in seen, seen[-300:])
    claims = at("ana", "office", "open", "expenses", room=True)
    said = [vault("paul", "passed", name, "my own entries are there") for name in ("sign-in", "leave", "expenses")]
    record(step, "Paul, who owns the systems, says that the data is right. Each service's own record names the user who opened it", all(s.get("by") == "paul" and s.get("user") == "ana" for s in said), (said, claims[-200:]))
    rows = vault("omar", "records")
    last = rows[-1] if isinstance(rows, list) and rows else {}
    record(step, "The record of the restore has its date, the time it took and the user who opened the data", last.get("time", "")[:10] == now()[:10] and last.get("minutes", 0) > 0 and last.get("user") == "ana" and last.get("opened"), last)


def outside_room(name):
    """What an office computer reaches."""
    return run("docker", "run", "--rm", "-i", "--network", "osa-users", "-v", f"{LAB}/network/hosts:/etc/hosts:ro", IMAGE, "python", "-c",
               "import socket, sys\ntry:\n    socket.create_connection((sys.argv[1], 8443), 3)\n    print('open')\nexcept OSError as e:\n    print('no way')", f"clean-{name}.osa.test")


def test_release():
    step = NAME["release"]
    three = ("login", "leave", "expenses")
    closed = {n: outside_room(n) for n in three}
    early = [vault(who, "release", "leave") for who in ("paul", "grace")]
    record(step, "Before the release nobody in the office reaches a rebuilt service", set(closed.values()) == {"no way"}, closed)
    record(step, "No service goes back before sign-in", all("sign-in goes first" in e.get("no", "") for e in early), early)
    one = vault("paul", "release", "sign-in")
    half = outside_room("login")
    two = vault("grace", "release", "sign-in")
    first = {n: outside_room(n) for n in three}
    record(step, "It takes the owner and the incident's commander", one.get("open") is False and half == "no way" and two.get("open") is True, (one, half, two))
    [vault(who, "release", "leave") for who in ("grace", "paul")]
    second = {n: outside_room(n) for n in three}
    record(step, "Each release opens one service: sign-in, and then leave", first == {"login": "open", "leave": "no way", "expenses": "no way"} and second == {"login": "open", "leave": "open", "expenses": "no way"}, (first, second))
    out = reach("clean-leave", ("login.osa.test", 8443), ("hr.osa.test", 8443), ("people.osa.test", 8443), ("backup-server.osa.test", 8443))
    works = out.pop("login.osa.test:8443")
    record(step, "The leave system reaches the sign-in service, which is back, and none of production's systems, which aren't", set(out.values()) == {"no way"}, out, works == "open")
    ana = at("ana", "office", "open", "leave", "/mine")
    record(step, "From her office computer Ana signs in and reads her request in the rebuilt leave system", "before the attack" in ana, ana[-300:])
    [vault(who, "release", "expenses") for who in ("grace", "paul")]


def test_practise():
    step = NAME["practise"]
    got = vault("grace", "report")
    rows = got.get("services", {})
    record(step, "Every service is back within its recovery time objective, counted from the opening of the copies", rows and all(r["state"] == "back" and r["minutes"] <= r["rto_minutes"] for r in rows.values()), rows)
    record(step, "The work lost is within each recovery point objective", rows and all(r["minutes of work lost"] <= r["rpo_minutes"] and r["within both"] for r in rows.values()), rows)
    state = vault("omar", "room")
    record(step, "The record of the recovery has every step with its time and who decided it", len(state.get("line", [])) >= 15 and any("grace releases" in x["what"] for x in state["line"]) and "began" not in state, [x["what"] for x in state.get("line", [])])
    since, shut = now(), vault("sol", "close")
    record(step, "The vault is closed again afterwards, and that is on Omar's phone", shut.get("closed") and "closed" in vault("nia", "send").get("no", "") and alerted("vault-closed", since), shut)


def clean_up():
    """Production as it was: the stranger's account and file are gone, sign-in runs, and the clean room is empty."""
    PLANTED.unlink(missing_ok=True)
    if GOT.get("sign-in off"):
        run("docker", "start", "osa-sign-in-server-1", "osa-sign-in-door-1")
    times()
    said = until(lambda: "gone" in (t := administrator("osa-admin", LAB / "network/hosts", f"for u in me.admin('/users?username={ROGUE}&exact=true'):\n    me.admin('/users/' + u['id'], 'DELETE')\nprint('gone')")) and t, 120, 3)
    company("paul", "remove", "ana", "expenses-raise")
    left = vault("mei", "clear")
    record(NAME["practise"], "After the drill the clean room is closed and empty, and production is as it was", said and left.get("empty") and outside_room("leave") == "no way", (said, left))


if __name__ == "__main__":
    guarded(prepare)
    for test in (test_copy, test_pull, test_lock, attack, test_alert, test_open, test_test, test_restore, test_rebuild, test_build, test_prove, test_release, test_practise, clean_up):
        guarded(test)
    versions = {"restic": "0.20.0", "clamav": "1.4.7", "openbao": "2.7.4", "versity s3 gateway": "1.12.0", "keycloak": "26.8.4"}
    sys.exit(finish(HERE, STEPS, versions, BEGUN))
