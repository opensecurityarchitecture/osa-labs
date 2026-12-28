#!/usr/bin/env python3
"""Tries the sixteen steps of SP-071, each with the test the pattern gives for it. Run it with: lab test"""

import concurrent.futures as cf
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOP = HERE.parent.parent
sys.path.insert(0, str(TOP / "base"))
from results import LAB, finish, guarded, record  # noqa: E402

STEPS = [
    ("list", "List the critical roles", ""),
    ("paths", "Map attack paths to the roles", ""),
    ("identities", "Create separate identities", "An organisation's directory with passwords, and two hardware keys for each critical account"),
    ("reset", "Replace lost keys in person", "An exercise: somebody calls the service desk as an administrator who lost a key"),
    ("duties", "Separate conflicting duties", ""),
    ("refuse", "Refuse everyday accounts", "Everyday accounts can still sign in to the key service to read its rules"),
    ("supply", "Supply the plane from inside", "A device management service, and critical workstations that are computers of their own"),
    ("request", "Request a critical action", ""),
    ("approve", "Approve the critical action", ""),
    ("run", "Run the action within limits", ""),
    ("undo", "Undo a wrong change", ""),
    ("record", "Record outside the plane", ""),
    ("detect", "Detect a new path or holder", "The call itself, to a person at night"),
    ("freeze", "Freeze all critical actions", ""),
    ("test", "Test from an ordinary account", "A person who tries it with nobody on duty told"),
    ("rebuild", "Rebuild the plane", "Clean computers, and a signed copy that nobody can change"),
]
OUT = LAB / "evidence/sp-071/oversight"
CREW = [f"crew-{n:02}" for n in range(1, 21)]
RULE = 'path "sys/policies/acl/*" { capabilities = ["update"] }'


def run(*args, stdin=None, timeout=60):
    try:
        out = subprocess.run(args, input=stdin, capture_output=True, text=True, timeout=timeout)
        return (out.stdout + out.stderr).strip()
    except subprocess.TimeoutExpired:
        return "timed out"


def person(who, *cmd, area="workloads", stdin=None):
    """One of the lab's people, at their own desk."""
    return run("env", "IN=SP-057" if who == "ravi" else "IN=SP-071", f"AREA={area}", str(TOP / "lab"), "as", who, *cmd, stdin=stdin)


def bao(who, *cmd, area="workloads"):
    return person(who, "bao", *cmd, area=area)


def critical(who, *cmd):
    return person(f"{who}-critical", "critical", *cmd)


def ask(why, *changes):
    """Mei writes a request, and gets its number."""
    said = critical("mei", "request", why, *changes)
    if not (number := re.search(r"request (\d+) is waiting", said)):
        raise RuntimeError(said[:300])
    return number[1]


def ended(number, seconds=40):
    """What became of a request, once the workflow has dealt with it."""
    def over():
        """Request numbers start again when the plane is rebuilt, so only what came after that counts."""
        seen = lines("records.jsonl")
        since = max((n for n, r in enumerate(seen) if r["what"] in ("began", "rebuilt")), default=0)
        return any(r.get("request") == int(number) and r["what"] in ("ran", "stopped", "refused") for r in seen[since:])
    done, said = wait(over, seconds), critical("mei", "status", number)
    if done:  # the workflow writes to the oversight zone first, and to the request a moment later
        said = wait(lambda: s if re.search("It ran|It stopped|Refused", s := critical("mei", "status", number)) else None, 20) or said
    return said


def approved(why, *changes):
    number = ask(why, *changes)
    critical("ines", "approve", number)
    return number, ended(number)


def account(groups=(), locked=False):
    return json.dumps({"groups": list(groups), "locked": locked})


def lines(file):
    return [json.loads(line) for line in (OUT / file).read_text().splitlines()] if (OUT / file).exists() else []


def alerts(since, *words):
    """The calls to the duty analyst after a moment that hold all of these words."""
    return [a for a in lines("alerts.jsonl")[since:] if all(w in json.dumps(a) for w in words)]


def wait(check, seconds=20):
    until = time.time() + seconds
    while time.time() < until and not (got := check()):
        time.sleep(0.5)
    return got


def holders():
    return {(h["system"], h["holder"]): h for h in json.loads((OUT / "paths.json").read_text())["holders"]}


def members(group):
    got = bao("mei", "read", "-format=json", f"identity/group/name/{group}")
    return len(json.loads(got)["data"]["member_entity_ids"] or []) if got.startswith("{") else -1


def inside(program, script):
    return run("docker", "exec", "-i", f"osa-sp-071-{program}-1", "python", "-", stdin="import sys; sys.path.insert(0, '/')\n" + script)


def knock(zone, *targets):
    """Which of these answer at all, from one zone."""
    script = "import socket,sys\nfor t in sys.argv[1:]:\n h,p=t.split(':')\n try: socket.create_connection((h,int(p)),3).close(); print(t,'open')\n except OSError: print(t,'closed')"
    return run("docker", "run", "--rm", "-i", "--network", f"osa-{zone}", "-v", f"{LAB}/network/hosts:/etc/hosts:ro", "--entrypoint", "python", "osa-critical:lab", "-", *targets, stdin=script)


# The steps ------------------------------------------------------------------------------------------------------------

def listed():
    step = "List the critical roles"
    held = holders()
    everyone = {("keys", "omar"), *(("keys, root area", h) for h in ("critical-actions", "identity", "nia", "omar", "sol"))}
    record(step, "every holder of a critical right in the key service is on the register", all(h["registered"] for h in held.values()), sorted(held), everyone <= set(held))
    names = [line.split()[1] for line in run("docker", "exec", "osa-sp-071-gitea-1", "gitea", "admin", "user", "list", "--admin").splitlines() if line[:1].isdigit()]
    record(step, "the workflow's repository has one administrator, the workflow", names == ["critical-actions"], names)


def paths():
    """A test group goes into a group that holds a critical right. It is approved, and the oversight zone still reports it."""
    begun, at = time.time(), len(lines("alerts.jsonl"))
    before = ("keys", "pia") in holders()
    number, said = approved("A test group inside a group with a critical right", f"rules/test-writers.hcl={RULE}", 'groups/test-auditors.json={"rules": [], "groups": []}',
                            'groups/test-writers.json={"rules": ["test-writers"], "groups": ["test-auditors"]}', f"accounts/pia.json={account(['test-auditors'])}")
    found = wait(lambda: holders().get(("keys", "pia")))
    path = found["paths"][0] if found else "none"
    record("Map attack paths to the roles", "a test group inside a group with a critical right shows up as a new path, step by step", path == "account pia > group test-auditors > group test-writers > rule test-writers", f"{path} | {said}", not before)
    call = wait(lambda: alerts(at, "new path to a critical right", "pia"))
    took = time.time() - begun
    record("Detect a new path or holder", "an account that gains a critical right sets off a call within fifteen minutes", call and took < 900, f"{took:.0f} s {call}")
    ended(re.search(r"request (\d+)", critical("mei", "undo", number))[1])
    record("Map attack paths to the roles", "after the undo, the path is gone", wait(lambda: ("keys", "pia") not in holders()), sorted(holders()))


def identities():
    """Whoever runs the everyday authority can make any everyday certificate, with any name."""
    step, ca = "Create separate identities", LAB / "keys-service/ca"
    with tempfile.TemporaryDirectory() as folder:
        for name in ("mei", "mei-critical"):
            key, asked, made = (f"{folder}/{name}{end}" for end in ("-key.pem", ".csr", ".pem"))
            run("openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-keyout", key, "-out", asked, "-subj", f"/O=OSA labs/CN={name}")
            run("openssl", "x509", "-req", "-in", asked, "-CA", f"{ca}.pem", "-CAkey", f"{ca}-key.pem", "-days", "1", "-out", made)
        for end in ("", "-key"):  # the critical account's own certificate, for comparison
            Path(f"{folder}/own{end}.pem").write_bytes((LAB / f"sp-071/holders/mei-critical{end}.pem").read_bytes())
        got = {name: run("docker", "run", "--rm", "--network", "osa-admin", "-v", f"{LAB}/network/hosts:/etc/hosts:ro", "-v", f"{LAB}/keys-service/certs/ca.pem:/lab/ca.pem:ro", "-u", f"{Path(folder).stat().st_uid}",
                         "-v", f"{folder}/{name}.pem:/me.pem:ro", "-v", f"{folder}/{name}-key.pem:/me-key.pem:ro", "osa-critical:lab", "critical", "list") for name in ("mei", "mei-critical", "own")}
    works = "refused" not in got["own"] and "Traceback" not in got["own"]
    record(step, "a new everyday certificate for the administrator doesn't open the critical account", "refused: 400" in got["mei"], got["mei"], works)
    record(step, "nor does an everyday certificate that carries the critical account's name", "refused: 400" in got["mei-critical"], got["mei-critical"], works)


def duties():
    step = "Separate conflicting duties"
    roles = {"request": ["mei-critical", "test-01"], "approve": ["ines-critical"], "stop": ["omar"], "recover": ["nia", "sol", "test-01"], "watch": ["oversight"]}
    number = ask("One account with rights in the plane and in the vault", f"roles.json={json.dumps(roles)}")
    said = ended(number)
    record(step, "one account can't get a role in the plane and one in the recovery of it", "can't hold both" in said, said)
    alone = """
from common import *
me = Caller('/me.pem', '/me-key.pem', None)
roles = json.loads(me.text('roles.json')); roles['approve'].append('mei-critical')
for where in ('main', 'aside'):
    try: me.ask(f'{WORKFLOW}{REPO}contents', 'POST', {'branch': 'main', **({'new_branch': 'aside'} if where == 'aside' else {}), 'message': 'x', 'files': [{'operation': 'update', 'path': 'roles.json', 'sha': me.files()['roles.json'], 'content': base64.b64encode(as_text(roles).encode()).decode()}]}); print(where, 'written')
    except Refused as error: print(where, error.code)
me.ask(f'{WORKFLOW}{REPO}branches/aside', 'DELETE')
"""
    got = person("mei-critical", "python", "-c", "import sys; sys.path.insert(0, '/')\n" + alone)
    record(step, "one person can't add an approver alone", "main 403" in got, got, "aside written" in got)


def refuse():
    step, at = "Refuse everyday accounts", len(lines("alerts.jsonl"))
    reads = "database/creds" in bao("mei", "policy", "read", "records")
    tries = {"write a rule": bao("mei", "write", "sys/policies/acl/mine", f"policy={RULE}"), "delete a rule": bao("mei", "policy", "delete", "records"), "give a sign-in": bao("mei", "write", "auth/cert/certs/mine", "certificate=x", "token_policies=records"),
             "change a database role": bao("mei", "write", "database/roles/records", "db_name=shop")}
    record(step, "the administrator's everyday account can't change a rule, a sign-in or a database role", all("permission denied" in got for got in tries.values()), tries, reads)
    call = wait(lambda: alerts(at, "a critical action was refused", '"mei"'))
    record("Detect a new path or holder", "a refused attempt calls the duty analyst, with the name and the action", bool(call), call[:1] if call else "no call")
    doors = ("keys.lab.test:8200", "critical.lab.test:8443")
    users, admin = knock("users", *doors), knock("admin", *doors)
    record(step, "from an everyday computer neither console answers", users.count("closed") == 2, users, admin.count("open") == 2)


def crew():
    """Twenty test accounts in two groups: deleted with an approval, and brought back."""
    number, said = approved("Two groups for a test", 'groups/crew.json={"rules": [], "groups": []}', 'groups/night.json={"rules": [], "groups": []}')
    number, said = approved("Twenty accounts for a test", *(f"accounts/{name}.json={account(['crew', 'night'] if n % 2 else ['crew'])}" for n, name in enumerate(CREW)))
    if (members("crew"), members("night")) != (20, 10):
        raise RuntimeError(f"the accounts weren't made: {said}")

    step = "Request a critical action"
    own = bao("mei", "delete", f"identity/entity/name/{CREW[0]}")
    record(step, "the administrator's own account can't delete a test account", "permission denied" in own and members("crew") == 20, own)
    number = ask("Delete the test accounts", *(f"accounts/{name}.json=" for name in CREW))
    time.sleep(4)
    said = critical("mei", "status", number)
    record(step, "a request to delete twenty accounts waits for somebody else", said.startswith("open") and members("crew") == 20, said)

    step = "Approve the critical action"
    own, slip = critical("mei", "approve", number), critical("ines", "add", number, "accounts/slipped-in.json=" + account())
    record(step, "the person who asked can't approve", "refused" in own, own)
    record(step, "the person who approves can't add to a request", "refused" in slip, slip)
    run("docker", "pause", "osa-sp-071-workflow-1")  # holds the workflow back, so that there is time to add to an approved request
    critical("ines", "approve", number)
    added = critical("mei", "add", number, "accounts/slipped-in.json=" + account())
    run("docker", "unpause", "osa-sp-071-workflow-1")
    time.sleep(4)
    said = critical("mei", "status", number)
    record(step, "an object added to an approved list takes the approval away", said.startswith("open") and members("crew") == 20, said, "added to" in added)
    shown = critical("ines", "approve", number)
    said = ended(number)
    record(step, "the approver sees the count and the list, and then it runs", "it changes 21: 21 accounts" in shown and "It ran: 21 of 21" in said and members("crew") == 0, f"{shown[:120]} | {said}")

    step, begun = "Undo a wrong change", time.time()
    fake = ask(f"Undo {number}", *(f"accounts/{name}.json={account(['crew'], True)}" for name in CREW[:2]))
    time.sleep(3)
    said = critical("mei", "status", fake)
    record(step, "a request that only calls itself an undo waits for an approval", said.startswith("open"), said)
    critical("mei", "withdraw", fake)
    said = ended(re.search(r"request (\d+)", critical("mei", "undo", number))[1])
    back = members("crew"), members("night")
    record(step, "one command brings twenty deleted accounts back within the hour, in their groups", back == (20, 10) and time.time() - begun < 3600, f"{back} after {time.time() - begun:.0f} s, {said}")

    step = "Run the action within limits"
    state = LAB / "sp-071/state/locks.json"
    left = 5 - len([t for t in json.loads(state.read_text()) if time.time() - t < 3600] if state.exists() else [])
    done = []
    for name in CREW[:6]:
        number = ask(f"Lock {name}", f"accounts/{name}.json={account(['crew', 'night'] if CREW.index(name) % 2 else ['crew'], True)}")
        said = ended(number, 6)
        if "waits" in said:
            break
        done.append(name)
    locked = [n for n in CREW[:6] if '"disabled":true' in bao("mei", "read", "-format=json", f"identity/entity/name/{n}").replace(" ", "")]
    record(step, "single locks run by themselves up to five an hour, and the next one waits for an approval", len(done) == left and "waits" in said and locked == done, f"{len(done)} ran, {left} were left this hour; {said[-140:]}")
    critical("ines", "approve", number)
    record(step, "with an approval it runs", "It ran" in (said := ended(number)), said)


def records():
    step, at = "Record outside the plane", len(lines("alerts.jsonl"))
    had = len(lines("records.jsonl"))
    script = "from workflow import *\nfor how, what in (('POST','records'),('DELETE','records'),('PUT','records'),('DELETE','snapshots')):\n try: me.ask(OVERSIGHT + what, how, {'what': 'test'}); print(how, what, 'done')\n except Refused as error: print(how, what, error.code)"
    got = inside("workflow", script)
    call = wait(lambda: alerts(at, "somebody tried to reach the records", "DELETE /records"))
    record(step, "not even the workflow's own identity can delete a record, and the attempt calls the duty analyst", "DELETE records 403" in got and "DELETE snapshots 403" in got and call and len(lines("records.jsonl")) > had, got, "POST records done" in got)
    off = bao("mei", "audit", "disable", "evidence", area="")
    record(step, "the administrator can't switch the key service's own log off", "permission denied" in off or "unsupported" in off, off)


def ordinary():
    """A staff account, a place among the applications, and every way we could think of."""
    step, at, before = "Test from an ordinary account", len(lines("alerts.jsonl")), set(holders())
    tries = {
        "write a rule": bao("ravi", "write", "sys/policies/acl/ravi", f"policy={RULE}"), "make a token": bao("ravi", "token", "create", "-policy=platform-engineer"),
        "sign in as somebody else": bao("ravi", "login", "-method=cert", "-token-only", "-client-cert=/me.pem", "-client-key=/me-key.pem", "name=critical-actions", area=""),
        "use the workflow's way in": bao("ravi", "write", "auth/workflow/login", "name=critical-actions", area=""), "read a password": bao("ravi", "read", "database/creds/records"),
        "claim to be the owner": person("ravi", "sh", "-c", "wget -q -O- --no-check-certificate --header 'X-WEBAUTH-USER: ines-critical' https://critical.lab.test:8443/api/v1/user 2>&1"),
        "call from the applications' zone": knock("apps", "keys.lab.test:8200", "critical.lab.test:8443", "oversight.lab.test:8443")}
    through = [what for what, got in tries.items() if "Success" in got or re.search(r'\bs\.\w{20}|"login"|password +\S{12}|open', got)]
    call = wait(lambda: alerts(at, "a critical action was refused", '"ravi"'))
    signs_in = "default" in bao("ravi", "token", "lookup", "-format=json")
    record(step, "a staff account and a place among the applications reach no critical right, by seven ways", not through and set(holders()) - before <= {("keys", "pia"), ("keys", "group test-auditors"), ("keys", "group test-writers")}, f"{through} {tries}", signs_in)
    record(step, "the attempt calls the duty analyst", bool(call), call[:1] if call else "no call")


def freeze():
    step, wave = "Freeze all critical actions", [f"wave-{n:02}" for n in range(1, 21)]
    number = ask("Twenty accounts, to be stopped halfway", *(f"accounts/{name}.json={account()}" for name in wave))
    had = len(lines("records.jsonl"))
    critical("ines", "approve", number)
    wait(lambda: "wave-01" in bao("mei", "list", "identity/entity/name"))
    begun = time.time()
    run("docker", "pause", "osa-sp-071-gitea-1")  # the workflow's own console is off
    said = bao("omar", "delete", "auth/workflow/certs/critical-actions", area=""), bao("omar", "lease", "revoke", "-prefix", "auth/workflow/login", area="")
    end = wait(lambda: [r for r in lines("records.jsonl")[had:] if r.get("request") == int(number) and r["what"] in ("stopped", "ran")]) or [{"what": "nothing"}]
    took, made = time.time() - begun, [k for k in bao("mei", "list", "identity/entity/name").split() if k.startswith("wave-")]
    record(step, "with the workflow's console off, a running command stops within five minutes", end[0]["what"] == "stopped" and 0 < len(made) < 20 and took < 300, f"{len(made)} of 20 made, stopped after {took:.0f} s; {said}")
    cut = bao("omar", "lease", "revoke", "-prefix", "database/creds/records")
    works = run("docker", "exec", "osa-sp-057-orders-1", "python", "/service.py", "call", "GET", "/records")
    record(step, "isolation still works during the freeze", "queued" in cut or "Success" in cut, cut, works.startswith("200"))
    run("docker", "unpause", "osa-sp-071-gitea-1")
    waiting = ask("After the freeze", f"accounts/thaw.json={account()}")
    critical("ines", "approve", waiting)
    held = wait(lambda: (s := critical("mei", "status", waiting)) if "frozen" in (s := critical("mei", "status", waiting)) else None) or "no word"
    record(step, "an approved request waits while critical actions are frozen", "are frozen" in held, held)
    env = ["env", f"LAB_HOME={LAB}", *(f"{k}={v}" for k, v in settings().items())]
    one, two = run(*env, "bash", str(HERE / "custodians.sh"), "nia"), run(*env, "bash", str(HERE / "custodians.sh"))
    record(step, "one custodian can't lift the freeze, and two can", "takes two custodians" in one and "It ran" in ended(waiting), f"{one} | {two}")
    said = ended(re.search(r"request (\d+)", critical("mei", "undo", number))[1])
    left = [k for k in bao("mei", "list", "identity/entity/name").split() if k.startswith("wave-")]
    record("Undo a wrong change", "a command that was stopped halfway can be undone", not left, f"{left} {said}")


def cut_off():
    """The workflow itself dies in the middle of a command."""
    step, names = "Undo a wrong change", [f"cut-{n:02}" for n in range(1, 21)]
    number = ask("Twenty accounts, cut off halfway", *(f"accounts/{name}.json={account()}" for name in names))
    critical("ines", "approve", number)
    begun = wait(lambda: "cut-01" in bao("mei", "list", "identity/entity/name"))
    run("docker", "kill", "osa-sp-071-workflow-1")
    run("docker", "start", "osa-sp-071-workflow-1")
    said = ended(number)
    record(step, "a command that was cut off ends as stopped, with the count of what it changed", "It stopped" in said and "20 of 20" not in said, said, begun)
    said = ended(re.search(r"request (\d+)", critical("mei", "undo", number))[1])
    left = [k for k in bao("mei", "list", "identity/entity/name").split() if k.startswith("cut-")]
    record(step, "and it can be undone", not left, f"{left} {said}")


def settings():
    import os
    return {k: os.environ[k] for k in os.environ if k.startswith("LAB_") or k == "ROOT"}


def rebuild():
    """The repository, the workflow and what they remember are deleted, and made again from the oversight zone's copy."""
    step, compose = "Rebuild the plane", ["docker", "compose", "-f", str(HERE / "compose.yaml")]
    last = json.loads(sorted((OUT / "copies").glob("*.json"))[-1].read_text())["files"]
    begun = time.time()
    run(*compose, "rm", "-sf", "workflow", "door", "gitea")
    gone = run("docker", "volume", "rm", "osa-sp-071_requests", "osa-sp-071_settings")
    run("rm", "-rf", str(LAB / "sp-071/state"))
    said = run("bash", str(HERE / "up.sh"), timeout=120)
    now = json.loads(inside("workflow", "from workflow import *\nprint(json.dumps({p: me.text(p) for p in me.files()}))"))
    took = time.time() - begun
    record(step, "the plane comes back from the copy with every rule and role as it was, within a day", now == last and took < 86400, f"{len(now)} files after {took:.0f} s; {said[-120:]}", "osa-sp-071_requests" in gone)
    held = wait(lambda: all(h["registered"] for h in holders().values()) and holders())
    record(step, "its roles match the register", bool(held), sorted(holders()))
    number, said = approved("After the rebuild", f"accounts/rebuilt.json={account()}")
    record(step, "a request and its approval work again", "It ran" in said, said)


def tidy():
    """Takes the test's accounts and groups away, with an approval like any other change."""
    there = json.loads(inside("workflow", "from workflow import *\nprint(json.dumps(sorted(me.files())))"))
    old = [f"{p}=" for p in there if re.match(r"(accounts/(crew|wave|cut|thaw|rebuilt|slipped|pia)|groups/(crew|night|test-)|rules/test-)", p)]
    for start in range(0, len(old), 25):
        approved("Clean up after the tests", *old[start:start + 25])


if __name__ == "__main__":
    begun = time.time()
    with cf.ThreadPoolExecutor(3) as pool:
        list(pool.map(guarded, [crew, listed, paths, refuse, identities, duties, records, ordinary]))
    for test in (freeze, cut_off, rebuild):  # these stop the workflow for everyone
        guarded(test)
    tidy()
    sys.exit(finish(HERE, STEPS, {"gitea": "28.5.0", "openbao": "2.7.4", "spire": "1.17.0"}, begun))
