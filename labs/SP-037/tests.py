#!/usr/bin/env python3
"""Tries the sixteen steps of SP-037, each with the test the pattern gives for it. Run it with: lab test"""

import concurrent.futures as cf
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
sys.path.insert(0, str(TOP / "base"))
from results import LAB, finish, guarded, record  # noqa: E402

STEPS = [
    ("protect", "Protect the access platform", "A hardware module for the master key, and a FIDO2 key for each administrator"),
    ("tiers", "Separate administration by tier", "A cloud console"),
    ("device", "Use a separate workstation", "A computer of its own, with its device key in a TPM"),
    ("request", "Request access for one task", "A fresh sign-in with a FIDO2 key. Certificates stand in here"),
    ("approve", "Approve the request", ""),
    ("grant", "Grant access for set hours", ""),
    ("session", "Single access route", "Sessions over RDP"),
    ("supplier", "Admit a supplier for one case", "An employee who watches the session"),
    ("password", "Keep the password off the device", "Systems that only take a password, which the broker enters and then changes"),
    ("change", "Make the approved change", ""),
    ("record", "Store the recording separately", "Storage that refuses any change for a year"),
    ("investigate", "Investigate unusual sessions", "The call itself, to a person at night"),
    ("end", "End a suspicious session", ""),
    ("review", "Review access every quarter", "The quarterly review itself, in which owners confirm each right"),
    ("emergency", "Open emergency access", "Two safes, two hardware keys, and a drill without the office network"),
    ("restore", "Restore the access platform", "Clean servers, and the key service's own backup, which SP-056's lab will cover"),
]
OUT, SYSTEMS, PROJECT = LAB / "evidence/sp-037", ("directory", "server-1", "laptop-1"), "osa-sp-037"
KEYS, L = LAB / "keys-service", LAB / "sp-037"
MOUNTS = ["-v", f"{KEYS}/people/mei.pem:/me.pem:ro", "-v", f"{KEYS}/people/mei-key.pem:/me-key.pem:ro", "-v", f"{KEYS}/certs/ca.pem:/lab/ca.pem:ro", "-v", f"{KEYS}/certs/identity-root.pem:/lab/identity-root.pem:ro",
          "-v", f"{LAB}/network/hosts:/etc/hosts:ro", "-v", f"{L}/passwd:/etc/passwd:ro", "-v", f"{L}/known/hosts:/lab/known_hosts:ro", "--tmpfs", "/tmp:mode=1777"]


def run(*args, stdin=None, timeout=60):
    try:
        out = subprocess.run(args, input=stdin or "", capture_output=True, text=True, timeout=timeout)
        return (out.stdout + out.stderr).strip()
    except subprocess.TimeoutExpired:
        return "timed out"


def person(who, *cmd, area="workloads", timeout=60):
    """One of the lab's people, at their own desk."""
    return run("env", f"AREA={area}", *([] if cmd[0] == "bao" else ["IN=SP-037"]), str(TOP / "lab"), "as", who, *cmd, timeout=timeout)


def access(who, *cmd, timeout=60):
    return person(who, "access", *cmd, timeout=timeout)


def inside(service, code):
    """Python in one of the lab's containers, with the identity that this program has."""
    return run("docker", "exec", "-i", f"{PROJECT}-{service}-1", "python", "-B", "-", stdin=code)


def wait(ready, seconds=30):
    until = time.time() + seconds
    while time.time() < until:
        if got := ready():
            return got
        time.sleep(0.5)
    return ready()


def lines(file):
    return [json.loads(line) for line in (OUT / file).read_text().splitlines()] if (OUT / file).exists() else []


def alerts(since, *words):
    """The calls to the duty analyst after a moment that hold all of these words."""
    return [a for file in ("access/alerts.jsonl", "recordings/alerts.jsonl") for a in lines(file) if a["time"] >= since and all(w in json.dumps(a) for w in words)]


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def ask(system, ticket, hours="1"):
    said = access("mei", "ask", system, ticket, hours)
    if not (number := re.search(r"request (\d+)\.", said)):
        raise RuntimeError(said[:300])
    return number[1]


OWNERS = {"directory": ("noor", "omar"), "server-1": ("ana",), "laptop-1": ("ravi",)}


def granted(system, ticket="4711", hours="1"):
    number = ask(system, ticket, hours)
    for who in OWNERS[system]:
        said = access(who, "approve", number)
    if "access is open" not in said:
        raise RuntimeError(said[:300])
    return number


def ssh(system, *cmd, timeout=60):
    return access("mei", "ssh", system, *cmd, timeout=timeout)


def in_background(system, seconds):
    return subprocess.Popen([str(TOP / "lab"), "as", "mei", "access", "ssh", system, f"echo ready; sleep {seconds}; echo over"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


def recordings(number):
    return sorted((OUT / "recordings/recordings").glob(f"{int(number):04d}-*.cast"))


def text_of(number):
    return "".join(f.read_text() for f in recordings(number))


# The steps ------------------------------------------------------------------------------------------------------------

def protect():
    step, since = "Protect the access platform", now()
    works = "platform-engineer" in person("mei", "bao", "token", "lookup")
    said = person("mei", "bao", "read", "ssh-tier-0/config/ca", area="access")
    record(step, "an administrator of the platform has no way into the area with the signing keys", "certificate" not in said.lower().split("error")[0] and "Code: 400" in said or "Code: 403" in said, said, works)
    raised = wait(lambda: alerts(since, "access platform's own area"), 15)
    record(step, "the attempt raises an alert", bool(raised), raised)
    said = inside("access", "from access import *\nme = identity('/run/id')\ntoken = ask(me, KEYS + 'access/auth/cert/login', {'name': 'access'})['auth']['client_token']\n"
                            "for path in ('ssh-tier-0/config/ca', 'ssh-tier-0/roles/session'):\n    try:\n        ask(me, KEYS + 'access/' + path, {}, {'X-Vault-Token': token})\n        print('changed')\n"
                            "    except Refused as error:\n        print(error.code)\n")
    record(step, "the request service has certificates signed, and can't change a key or a rule", said.split() == ["403", "403"], said)
    said = access("mei", "owner", "server-1", "mei")
    number = re.search(r"request (\d+)", said)
    owners = inside("access", "from access import *\nprint(state['owners']['server-1'])")
    record(step, "a new approver waits for two people who hold that role", "two approvals" in said and "mei" not in owners, f"{said}; {owners}")
    raised = wait(lambda: alerts(since, "change of approvers", "mei"), 10)
    mine = access("mei", "approve", number[1])
    record(step, "an administrator can't approve that alone, and it raises an alert", "nobody approves their own" in mine and bool(raised), f"{mine}; {raised}")


def tiers():
    """A certificate for tier 0 is taken from the broker, and tried everywhere. It gets no further than its own tier."""
    step, since, number = "Separate administration by tier", now(), granted("directory", "4714")
    said = inside("broker", f"""from common import *
with tempfile.TemporaryDirectory(dir="/run/sessions") as folder:
    me = identity(folder)
    got = ask(me, ACCESS + "session", {{"request": {number}, "public_key": new_key(folder)}})
    Path(folder, "key-cert.pub").write_text(got["certificate"] + "\\n")
    for host in ("directory", "server-1", "laptop-1"):
        out = subprocess.run(["ssh", "-q", "-i", folder + "/key", "-o", "IdentitiesOnly=yes", "-o", "UserKnownHostsFile=/keys/broker/known_hosts", "admin@" + host + ".osa.test", "hostname"], capture_output=True, text=True)
        print(host, out.returncode, out.stdout.strip())
""")
    record(step, "a certificate for tier 0 opens nothing on tier 1 or tier 2", "server-1 255" in said and "laptop-1 255" in said, said, "directory 0 directory" in said)
    raised = wait(lambda: alerts(since, "another system or tier", "server-1") and alerts(since, "another system or tier", "laptop-1"), 15)
    record(step, "each attempt raises an alert", bool(raised), raised)


def device():
    step = "Use a separate workstation"
    probe = "import socket,sys\nfor host, port in (('access.osa.test', 8443), ('203.0.113.30', 443), ('1.1.1.1', 443)):\n    try:\n        socket.create_connection((host, port), 3).close(); print('open')\n    except OSError:\n        print('closed')\n"
    said = person("mei", "python", "-c", probe).split()
    record(step, "webmail and the rest of the web can't be reached from it", said[1:3] == ["closed", "closed"], said, said[:1] == ["open"])
    said = person("mei", "sh", "-c", "cp /bin/busybox /tmp/tool && chmod 755 /tmp/tool && /tmp/tool id; echo x > /usr/local/bin/x")
    record(step, "a program that somebody brings along doesn't start, and nothing can be installed", "Permission denied" in said and "can't create" in said and "uid=" not in said, said, "uid=" in person("mei", "busybox", "id"))


def request():
    step = "Request access for one task"
    laptop = run("docker", "run", "--rm", "--network", "osa-users", "-u", f"{os.getuid()}:{os.getgid()}", *MOUNTS, "osa-access:lab", "access", "ask", "server-1", "4711")
    record(step, "a request from an ordinary laptop is refused, with the same certificate", "administrator's workstation" in laptop, laptop, bool(ask("server-1", "4711")))
    record(step, "a request with a closed ticket is refused", "isn't open" in (said := access("mei", "ask", "server-1", "4700")), said)
    record(step, "a developer can't ask for administrator access", "isn't an administrator" in (said := access("ana", "ask", "server-1", "4711")), said)


def approve():
    step, number = "Approve the request", ask("directory", "4714")
    record(step, "nobody approves their own request", "nobody approves their own" in (said := access("mei", "approve", number)), said)
    record(step, "somebody who doesn't answer for the system can't approve it", "doesn't answer for" in (said := access("ana", "approve", number)), said)
    first, again = access("noor", "approve", number), access("noor", "approve", number)
    status = next(line for line in access("mei", "list").splitlines() if line.split()[0] == number)
    second = access("omar", "approve", number)
    record(step, "at tier 0 one approval opens nothing, given once or twice", "1 more approval" in first and "second person" in again and " waiting" in status, f"{first}; {again}; {status}", "access is open" in second)
    said = access("mei", "ask", "laptop-1", "4713")
    record(step, "a listed routine task passes on its ticket", "It is open" in said, said)


def grant():
    """The hours are seconds here: 0.005 hours are 18 seconds."""
    step = "Grant access for set hours"
    record(step, "more than one hour at tier 0 is refused", "the most is 1 hours" in (said := access("mei", "ask", "directory", "4714", "2")), said)
    number, begun = granted("laptop-1", "4711", "0.005"), time.time()
    out = in_background("laptop-1", 60).communicate(timeout=90)[0]
    took = time.time() - begun
    record(step, "a session is closed when its time is over", "its time is over" in out and "over\n" not in out.replace("time is over", "") and took < 30, f"{took:.0f} s; {out}", "ready" in out)
    said = inside("broker", f"""from common import *
with tempfile.TemporaryDirectory(dir="/run/sessions") as folder:
    try:
        ask(identity(folder), ACCESS + "session", {{"request": {number}, "public_key": new_key(folder)}}); print("a certificate")
    except Refused as error:
        print(error.text)
""")
    record(step, "the right is gone too: the broker gets no certificate any more", "isn't open any more" in said, said)


def session():
    step, number = "Single access route", granted("server-1")
    said = person("mei", "python", "-c", "import socket\nfor host in ('directory', 'server-1', 'laptop-1'):\n    for port in (22, 3389):\n        try:\n            socket.create_connection((host + '.osa.test', port), 2).close(); print('open')\n        except OSError:\n            print('closed')\n").split()
    through = ssh("server-1", "hostname")
    record(step, "the workstation reaches no system directly, over SSH or RDP", said == ["closed"] * 6, said, through == "server-1")
    came = [line for line in (OUT / "systems/server-1.log").read_text().splitlines() if "Accepted publickey for admin" in line and f"request {number} " in line]
    record(step, "the system saw the broker's address and the administrator's name", bool(came) and ".50.40 " in came[-1] and " mei " in came[-1], came[-1:] or "nothing")
    said = person("mei", "sh", "-c", "ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes open@broker.osa.test hostname")
    record(step, "the broker lets nobody in without a certificate", "Permission denied" in said, said, through == "server-1")


def supplier():
    step = "Admit a supplier for one case"
    record(step, "a supplier's engineer gets no session without an open case", "no case is open" in (before := access("tom", "visit", "hostname")), before)
    record(step, "an engineer can't open a case alone, and nobody can open one at tier 0", "refused" in (one := access("mei", "invite", "tom", "server-1", "4712")) and "refused" in (two := access("ana", "invite", "tom", "directory", "4712")), f"{one}; {two}")
    said = access("ana", "invite", "tom", "server-1", "4712")
    here = access("tom", "visit", "hostname")
    number = re.search(r"request (\d+)", said)[1]
    record(step, "with a case it is that one system, with a recording under the engineer's name", here == "server-1" and "tom" in text_of(number), f"{said}; {here}")
    direct = person("tom", "python", "-c", "import socket\nfor host, port in (('broker', 22), ('server-1', 22), ('laptop-1', 22), ('access', 8443)):\n    try:\n        socket.create_connection((host + '.osa.test', port), 2).close(); print('open')\n    except OSError:\n        print('closed')\n").split()
    record(step, "nothing but the broker answers from outside", direct[1:] == ["closed"] * 3, direct, direct[:1] == ["open"])


def password():
    """What stands on the workstation during a session is a key for the broker. It opens no system."""
    step, number = "Keep the password off the device", granted("server-1")
    open_one = in_background("server-1", 12)
    try:
        open_one.stdout.readline()
        desk = next(line.split()[0] for line in run("docker", "ps", "--filter", "ancestor=osa-access:lab", "--format", "{{.Names}} {{.Command}}").splitlines() if not line.startswith(PROJECT) and "access" in line)
        found = run("docker", "exec", desk, "sh", "-c", "for f in $(find /tmp -name '*-cert.pub'); do ssh-keygen -L -f $f | grep -A1 -E 'Key ID|Principals'; done; env | grep -i -E 'pass|token|secret'")
        # The same key and certificate, tried on the system from the broker's own address
        key, cert = (run("docker", "exec", desk, "sh", "-c", f"cat /tmp/*/{f}") + "\n" for f in ("key", "key-cert.pub"))
        said = inside("broker", f"""from common import *
with tempfile.TemporaryDirectory(dir="/run/sessions") as folder:
    file = Path(folder, "key"); file.touch(0o600); file.write_text({key!r}); Path(folder, "key-cert.pub").write_text({cert!r})
    print(subprocess.run(["ssh", "-q", "-i", folder + "/key", "-o", "IdentitiesOnly=yes", "-o", "UserKnownHostsFile=/keys/broker/known_hosts", "admin@server-1.osa.test", "hostname"], capture_output=True, text=True).returncode)
""")
    finally:
        out = open_one.communicate(timeout=60)[0]
    record(step, "the workstation holds no password, and its certificate names the broker alone", f"request {number} mei" in found and "open" in found and "server-1" not in found and "=" not in found, found)
    record(step, "what the workstation holds opens no system, even from the broker's address", said == "255", said, "over" in out)
    ssh("server-1", "hostname")
    used = re.findall(r"Accepted publickey for admin .*?ECDSA-CERT (SHA256:\S+) ID mei request " + number + " ", (OUT / "systems/server-1.log").read_text())
    record(step, "each session has a key of its own", len(used) >= 2 and len(set(used)) == len(used), used)


def change():
    step, made = "Make the approved change", []
    number = granted("server-1")
    for n in range(1, 6):
        ssh("server-1", f"echo value-{n} > /srv/settings/test-{n}")
    asked = {r["request"]: r for r in lines("access/requests.jsonl") if "opened" in r}
    for file in recordings(number):
        head = json.loads(file.read_text().splitlines()[0])
        made.append({"command": head["command"], "ticket": head["ticket"], "approved_by": head["approved_by"], "who": head["title"].split()[0], "request": asked[head["request"]]["approved_by"]})
    whole = [m for m in made if m["ticket"] == "4711" and m["approved_by"] == ["ana"] == m["request"] and m["who"] == "mei" and "value-" in m["command"]]
    there = ssh("server-1", "cat /srv/settings/test-*").split()
    record(step, "five changes each have a ticket, an approver, a person and a recording", len(whole) == 5, made, there == [f"value-{n}" for n in range(1, 6)])
    ssh("server-1", "rm /srv/settings/test-*")


def store():
    """The link to the store breaks in the middle of a session."""
    step, since, number = "Store the recording separately", now(), granted("server-1")
    said = ssh("server-1", "echo a line for the recording")
    file = recordings(number)[0]
    record(step, "the screen is in the store, outside the broker's reach", "a line for the recording" in file.read_text(), file.name, "a line for the recording" in said)
    chain, sums = hashlib.sha256(), []
    for line in file.read_text().splitlines():
        chain.update(json.dumps(json.loads(line)).encode())
        sums.append(chain.hexdigest())
    record(step, "each piece has a checksum that covers the ones before it", sums == file.with_suffix(".sums").read_text().split(), f"{len(sums)} pieces")
    said = inside("broker", f"""from common import *
me = identity("/run/sessions")
for path, what in (("append/{file.stem}", [9, "o", "changed"]), ("recordings", {{}})):
    try:
        ask(me, RECORDINGS + path, what); print("done")
    except Refused as error:
        print(error.code)
""")
    record(step, "the broker can't add to a finished recording, or read one", said.split() == ["409", "403"], said)
    open_one = in_background("server-1", 60)
    ready = open_one.stdout.readline()
    begun = time.time()
    run("docker", "pause", f"{PROJECT}-recordings-1")
    try:
        out = open_one.communicate(timeout=40)[0]
        took = time.time() - begun
        blind = ssh("server-1", "hostname", timeout=40)
    finally:
        run("docker", "unpause", f"{PROJECT}-recordings-1")
    record(step, "when the link breaks, the open session closes within seconds", "the recording stopped" in out and took < 15, f"{took:.0f} s; {out}", "ready" in ready)
    record(step, "and no new session starts", "server-1" not in blind.split(), blind)
    raised = wait(lambda: alerts(since, "session was closed", "recording stopped"), 10)
    record(step, "it raises an alert", bool(raised), raised)


def investigate():
    step, since = "Investigate unusual sessions", now()
    access("noor", "unlock", "mei")  # what was asked before doesn't count any more
    said = inside("access", "print('ok')")
    many = run("docker", "run", "--rm", "-i", "--network", "osa-admin", "-u", f"{os.getuid()}:{os.getgid()}", *MOUNTS, "osa-access:lab", "python", "-B", "-", stdin="""from common import *
for n in range(1, 25):
    try:
        ask(("/me.pem", "/me-key.pem"), ACCESS + "request", {"system": "server-1", "ticket": "4711"})
    except Refused as error:
        print(n, error.text); break
""")
    record(step, "the twentieth request in ten minutes is blocked, and the account with it", many.startswith("20 ") and "locked" in access("mei", "ask", "server-1", "4711"), many, said == "ok")
    raised = wait(lambda: alerts(since, "bulk requests", "mei"), 10)
    record(step, "security operations get an alert", bool(raised), raised)
    access("noor", "unlock", "mei")
    name = access("omar", "recordings").split()[-1]
    without, other, seen = access("omar", "watch", name, "-"), access("mei", "watch", name, "17"), access("omar", "watch", name, "17")
    record(step, "a recording opens for security operations with a case number, and for nobody else", "refused" in without and "ticket" not in other and "ticket" in seen, f"{without}; {other}; {seen[:80]}")
    viewed = lines("recordings/viewed.jsonl")[-1]
    record(step, "who watched it is written down", (viewed["who"], viewed["recording"], viewed["case"]) == ("omar", name, "17"), viewed)


def end():
    step, number = "End a suspicious session", granted("server-1")
    open_one = in_background("server-1", 60)
    ready, begun = open_one.stdout.readline(), time.time()
    said = access("omar", "end", "mei")
    out = open_one.communicate(timeout=40)[0]
    took = time.time() - begun
    record(step, "a hostile session closes within five minutes", "ended by security operations" in out and took < 300, f"{took:.0f} s; {out}", "ready" in ready)
    again, new = ssh("server-1", "hostname"), access("mei", "ask", "server-1", "4711")
    record(step, "the account gets no new session and no new access", "no open access" in again and "locked" in new, f"{again}; {new}")
    lone = access("omar", "unlock", "mei")
    back = access("noor", "unlock", "mei")
    record(step, "another person opens the account again", "refused" in lone and "open again" in back, f"{said}; {lone}; {back}")


def review():
    step, since, box = "Review access every quarter", now(), f"{PROJECT}-server-1-1"
    run("docker", "exec", box, "adduser", "-D", "test-admin")
    run("docker", "exec", box, "addgroup", "test-admin", "wheel")
    there = "test-admin" in run("docker", "exec", box, "id", "test-admin").split("groups=")[-1] and "wheel" in run("docker", "exec", box, "id", "test-admin")
    gone, begun = wait(lambda: "wheel" not in run("docker", "exec", box, "id", "test-admin"), 60), time.time()
    raised = alerts(since, "isn't on the list", "test-admin")
    record(step, "an administrator added by hand is found and removed within a day", bool(gone), f"{time.time() - begun:.0f} s", there)
    record(step, "it raises an alert", bool(raised), raised)
    run("docker", "exec", box, "deluser", "test-admin")
    listed = json.loads(inside("access", "from access import *\nprint(json.dumps(state['found']))"))
    record(step, "the listed administrators stay, on all three systems", all(listed[s]["admins"] == ["admin", "emergency"] or set(listed[s]["admins"]) == {"admin", "emergency", "test-admin"} for s in SYSTEMS), listed)


def emergency():
    step, since, names = "Open emergency access", now(), [f"{PROJECT}-{s}-1" for s in ("scan", "broker", "access")]
    run("docker", "stop", "-t", "1", *names)
    try:
        down = access("mei", "ssh", "server-1", "hostname", timeout=30)
        got = {(who, s): access(who, "emergency", s, "hostname") for who in ("nia", "sol") for s in SYSTEMS}
        record(step, "both accounts reach all three systems with the broker and the request service down", all(v == s for (_, s), v in got.items()), got, "server-1" not in down.split())
        raised = wait(lambda: len(alerts(since, "emergency access was used", "emergency-nia")) == 3 == len(alerts(since, "emergency access was used", "emergency-sol")) and alerts(since, "emergency-sol"), 15)
        record(step, "each use raises an alert that goes to a phone", bool(raised) and "phone" in raised[0], raised)
    finally:
        run("docker", "start", names[2], names[1])
        run("docker", "start", names[0])
    wait(lambda: "requests" in inside("access", "from access import *\nprint('requests' in state and 'requests')") and access("mei", "list"), 30)
    said = person("nia", "sh", "-c", "mkdir /tmp/k && cp /safe/* /tmp/k && chmod 600 /tmp/k/key && ssh -q -i /tmp/k/key -o IdentitiesOnly=yes -o UserKnownHostsFile=/lab/known_hosts admin@server-1.osa.test hostname; echo code $?")
    record(step, "an emergency key opens the emergency account alone", "code 255" in said, said, got[("nia", "server-1")] == "server-1")


def restore():
    step, compose = "Restore the access platform", ["docker", "compose", "-f", str(HERE / "compose.yaml")]
    begun, before = time.time(), max(r.get("request") or 0 for r in lines("access/requests.jsonl"))
    run(*compose, "down", timeout=90)
    kept = json.loads((L / "state/state.json").read_text())["owners"]
    for folder in ("state", "broker", "systems", "authorities", "known"):  # everything but the emergency keys, which are in their safes
        run("rm", "-rf", str(L / folder))
    said = run("bash", str(HERE / "up.sh"), timeout=120)
    if "are ready" not in said:
        raise RuntimeError(said[-300:])
    number = int(granted("server-1"))
    here = ssh("server-1", "hostname")
    took = time.time() - begun
    record(step, "the platform is rebuilt from its code, and a brokered session works", here == "server-1", f"{took:.0f} s; {here}; {said[-150:]}", bool(kept))
    record(step, "the numbers of the requests go on where the record ended", number > before, (before, number))
    direct = access("sol", "emergency", "directory", "hostname")
    record(step, "the emergency accounts still work afterwards", direct == "directory", direct)


if __name__ == "__main__":
    begun = time.time()
    access("noor", "unlock", "mei")
    with cf.ThreadPoolExecutor(3) as pool:
        list(pool.map(guarded, [grant, protect, tiers, session, device, request, review, approve, supplier]))
    access("noor", "unlock", "mei")  # the tests ask more often than a person would
    for test in (password, change, store, investigate, end, emergency, restore):  # these lock the account, or stop a service for everyone
        guarded(test)
    sys.exit(finish(HERE, STEPS, {"openssh": run("docker", "run", "--rm", "-u", "root", "osa-access:lab", "ssh", "-V").split(",")[0].removeprefix("OpenSSH_"), "openbao": "2.7.4", "spire": "1.17.0"}, begun))
