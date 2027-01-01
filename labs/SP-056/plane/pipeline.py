"""
The clean room's own pipeline. It gets the copies from the vault, and never from production. It opens them, compares every file with the backup's own catalogue, scans them,
and compares the code with the list that was approved when it was released. Then it builds one service after another, with new keys, from the code in the copies.

A server here starts empty and takes only what this pipeline signed. Nobody signs in to a server, and no step is done by hand.
"""

import hashlib
import importlib
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

from common import No, keep, load, note, stamp
from recovery import alert, call, command, serve, sums

ROOM, OPEN, SERVERS, STATE = Path("/work/repository"), Path("/work/open"), Path("/servers"), Path("/work/state.json")
GATE, PLAN = "https://clean-gate.osa.test:8447", json.loads(Path("/settings/services.json").read_text())
PARTS = {"sign-in": ("db", "sign-in", "login"), "leave": ("leave",), "expenses": ("expenses",)}
NAMES = {"db": "sign-in-db.osa.test", "sign-in": "sign-in-server.osa.test", "login": "login.osa.test", "leave": "leave.osa.test", "expenses": "expenses.osa.test"}
secret, turn = Path("/secret"), threading.RLock()   # /secret is memory. The keys of the vault are gone when this program stops
state = load(STATE, {"run": None})


def mark(what, **about):
    state.setdefault("line", []).append({"at": stamp(), "after": round(time.time() - state["began"], 1), "what": what, **about})
    keep(STATE, state)
    print(what, about or "", flush=True)


def empty(folder):
    folder.mkdir(parents=True, exist_ok=True)
    for inside in folder.iterdir():
        shutil.rmtree(inside) if inside.is_dir() else inside.unlink()


def clear():
    """The room closes, every server goes back to empty, and nothing of an earlier run is left."""
    call(f"{GATE}/close-all", "POST", {})
    for name in NAMES:
        for file in ("manifest.sig", "manifest.json", "go"):
            (SERVERS / name / file).unlink(missing_ok=True)
    for name in NAMES:
        for folder in ("code", "keys", "state", "conf"):
            empty(SERVERS / name / folder)
    for folder in (ROOM, OPEN, Path("/work/keys"), secret):
        empty(folder)
    state.clear()


def begin(ask):
    clear()
    state.update(run=ask.body["run"], until=ask.body["until"], by=ask.body["by"], began=time.time(), line=[], found={}, built=[], passed={}, votes={}, released=[], ready=False)
    mark("the clean room is empty")
    return {"run": state["run"]}


def take(ask):
    name = ask.path.removeprefix("/file/")
    if not re.fullmatch(r"config|(?:data/[0-9a-f]{2}|index|keys|snapshots)/[0-9a-f]{64}", name) or state.get("ready"):
        raise No(400, "that isn't a file of a repository, or this run has all its files")
    if name != "config" and hashlib.sha256(ask.raw).hexdigest() != name.rsplit("/", 1)[1]:
        raise No(409, f"{name} isn't what its name says")
    file = ROOM / name
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_bytes(ask.raw)
    return {"taken": name}


def opened(ask):
    for name in ("key", "ca", "ca_key"):
        (secret / name).write_text(ask.body[name].rstrip("\n") + "\n")
        (secret / name).chmod(0o600)
    mark("the copies arrived from the vault", files=sum(p.is_file() for p in ROOM.rglob("*")))
    threading.Thread(target=check, daemon=True).start()
    return {"checking": True}


def check():
    try:
        with turn:
            restore()
            compare()
            scan()
            state["ready"] = True
            mark("the copies are checked", found=sum(map(len, state["found"].values())))
    except (No, OSError, KeyError, ValueError, subprocess.SubprocessError) as error:
        state["stopped"] = str(error)[:300]
        mark("stopped", why=str(error)[:300])
        alert("restore-stopped", f"the restore stopped: {str(error)[:200]}")


def restore():
    env = {"RESTIC_REPOSITORY": str(ROOM), "RESTIC_PASSWORD_FILE": "/secret/key", "RESTIC_CACHE_DIR": "/tmp/cache"}
    command("restic", "check", "--read-data", "--no-lock", "-q", env=env)
    all_ = json.loads(command("restic", "snapshots", "--json", "--no-lock", env=env))
    # A snapshot's own time can be false. The one to open is the newest that carries a time from before the point that was chosen
    good = [s for s in all_ if s["time"][:19] + "Z" <= state["until"]]
    odd = [s["short_id"] for s in all_ if s not in good]
    if odd:
        alert("false-time", "a copy carries a time that is later than its arrival in the vault", snapshots=odd)
    last = max(good, key=lambda s: s["time"])
    command("restic", "restore", last["id"], "--target", str(OPEN), "--no-lock", "-q", env=env)
    state["snapshot"], state["snapshots"] = last["short_id"], len(all_)
    mark("the newest copy from before the chosen time is open", snapshot=last["short_id"], made=last["time"][:19] + "Z")


def compare():
    """Every file against the catalogue that was made with it, the code against the list that was approved, and every service on the plan against what is there."""
    catalogue = json.loads((OPEN / "catalogue.json").read_text())
    missing = sorted(set(PLAN) - set(catalogue["services"]))
    if missing:
        raise No(409, f"the copy has no {', '.join(missing)}")
    wrong = [f"{name}/{f}" for name, about in catalogue["services"].items() for f, s in about["files"].items() if sums(OPEN / name).get(f) != s]
    if wrong:
        raise No(409, f"not as the catalogue says: {', '.join(wrong[:5])}")
    state["taken"] = {name: about["taken"] for name, about in catalogue["services"].items()}
    state["newest file"] = max(state["taken"].values())
    if state["newest file"] > state["until"]:
        raise No(409, "the copy holds files from after the chosen time")
    approved, now = json.loads(Path("/settings/approved-code.json").read_text()), sums(OPEN / "code")
    strange = sorted(k for k in {*approved, *now} if approved.get(k) != now.get(k))
    if strange:
        state["found"]["code"] = [f"{k} isn't the approved code" for k in strange]
    mark("every file is as the catalogue says", services=len(state["taken"]))


def scan():
    """Known malware by signature, and the indicators that the incident team wrote down. What is found stops the service it's in."""
    got = subprocess.run(["clamscan", "-d", "/settings/signatures.ndb", "-r", "--infected", "--no-summary", str(OPEN)], capture_output=True, text=True)
    if got.returncode not in (0, 1):
        raise No(500, f"the scan failed: {got.stderr[-200:]}")
    hits = [line.removeprefix(f"{OPEN}/") for line in got.stdout.splitlines() if line.endswith("FOUND")]
    known = load("/settings/indicators.json", {"sums": [], "texts": []})
    for file in OPEN.rglob("*"):
        if file.is_file():
            data = file.read_bytes()
            hits += [f"{file.relative_to(OPEN)}: an indicator of this incident" for _ in [0] if hashlib.sha256(data).hexdigest() in known["sums"] or any(t.encode() in data for t in known["texts"])]
    for hit in hits:
        state["found"].setdefault(hit.split("/")[0], []).append(hit)
    if state["found"]:
        alert("found-in-a-copy", "the scan found something in the copies, so nothing that holds it is built", where=sorted(state["found"]))
    mark("scanned", files=sum(p.is_file() for p in OPEN.rglob("*")), found=len(hits))


def issue(folder, file, name, use="serverAuth", cn=None):
    """A new certificate from the recovery's own authority, which the company's devices trust because the company's authority signed it. Its key lay in the vault."""
    folder.mkdir(parents=True, exist_ok=True)
    key, pem = folder / f"{file}-key.pem", folder / f"{file}.pem"
    command("openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-keyout", str(key), "-out", "/tmp/new.csr", "-subj", f"/O=OSA labs/CN={cn or name}")
    Path("/tmp/new.ext").write_text(f"basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage={use}\nsubjectAltName=DNS:{name}\n")
    own = command("openssl", "x509", "-req", "-in", "/tmp/new.csr", "-CA", "/secret/ca", "-CAkey", "/secret/ca_key", "-days", "30", "-extfile", "/tmp/new.ext")
    pem.write_text(own + (secret / "ca").read_text())


def sign(server, start, environment, service):
    """The list of what this server may hold, with a signature. The server checks both before it starts."""
    at = SERVERS / server
    files = {f"/{folder}/{k}": v for folder in ("code", "keys") for k, v in sums(at / folder).items()}
    text = json.dumps({"service": service, "run": state["run"], "start": start, "environment": environment, "files": files}, indent=1)
    (at / "manifest.json").write_text(text)
    got = subprocess.run(["openssl", "dgst", "-sha384", "-sign", "/keys/rebuild.pem"], input=text.encode(), capture_output=True, check=True)
    (at / "manifest.new").write_bytes(got.stdout)
    (at / "manifest.new").rename(at / "manifest.sig")


def answers(name, port, seconds=150, tls=True):
    until = time.time() + seconds
    context = ssl.create_default_context(cafile="/lab/ca.pem")
    while time.time() < until:
        try:
            with socket.create_connection((name, port), 3) as wire:
                if not tls:
                    return True
                with context.wrap_socket(wire, server_hostname=name):
                    return True
        except OSError:
            time.sleep(0.5)
    raise No(504, f"{name} didn't start within {seconds} seconds")


def sign_in():
    """The directory first: its database, the sign-in service with keys of its own, and the door."""
    trust = OPEN / "keys"
    db = SERVERS / "db"
    issue(db / "keys", "db", NAMES["db"])
    (db / "keys/ca.pem").write_text(Path("/lab/ca.pem").read_text() + (secret / "ca").read_text())
    shutil.copy(OPEN / "code/hba.conf", db / "conf/hba.conf")
    issue(Path("/work/keys/db"), "client", "rebuild.osa.test", "clientAuth", "keycloak")
    (db / "go").write_text(state["run"])
    to = f"host={NAMES['db']} dbname=keycloak user=keycloak sslmode=verify-full sslrootcert=/lab/ca.pem sslcert=/work/keys/db/client.pem sslkey=/work/keys/db/client-key.pem connect_timeout=3"
    for _ in range(120):
        if subprocess.run(["psql", "-qAt", to, "-c", "select 1"], capture_output=True, text=True).stdout.strip() == "1":
            break
        time.sleep(0.5)
    else:
        raise No(504, "the database didn't start")
    command("psql", "-q", "-v", "ON_ERROR_STOP=1", "-1", to, "-f", str(OPEN / "directory/directory.sql"))
    mark("the directory's database is restored", people=int(command("psql", "-qAt", to, "-c", "select count(*) from user_entity")))

    server = SERVERS / "sign-in"
    issue(server / "keys", "server", NAMES["sign-in"])
    issue(server / "keys", "client", NAMES["sign-in"], "clientAuth", "keycloak")
    subprocess.run(["openssl", "pkcs8", "-topk8", "-nocrypt", "-outform", "DER", "-in", str(server / "keys/client-key.pem"), "-out", str(server / "keys/client-key.der")], check=True, capture_output=True)
    shutil.copy("/lab/ca.pem", server / "keys/ca.pem")
    (server / "keys/trust").mkdir()
    for file in trust.glob("*.pem"):
        shutil.copy(file, server / "keys/trust")
    first = secrets.token_hex(32)
    (server / "conf/first").write_text(first)
    (server / "go").write_text(state["run"])
    door = SERVERS / "login"
    issue(door / "keys", "door", NAMES["login"])
    shutil.copy("/lab/ca.pem", door / "keys/ca.pem")
    shutil.copy(trust / "devices.pem", door / "keys/devices.pem")
    shutil.copy(OPEN / "code/door.conf", door / "conf/door.conf")
    answers(NAMES["sign-in"], 8443)
    (door / "go").write_text(state["run"])
    answers(NAMES["login"], 8444, 30)
    mark("the sign-in service runs")
    renew(first)
    (server / "conf/first").unlink()


def renew(first):
    """Everything that opened something before is replaced: the signing keys, the applications' keys, the administrators' passkeys and every session. The attacker may hold any of them."""
    os.environ.update(SIGN_IN="https://login.osa.test:8444", TRUST="/lab/ca.pem")
    sys.path.insert(0, str(OPEN / "code"))
    sys.modules.pop("keycloak", None)
    kc = importlib.import_module("keycloak")   # the company's own code for this, out of the vault
    sys.path.pop(0)
    me = kc.Client("recovery", secret=first, realm="master")
    for _ in range(120):
        try:
            me.bearer()
            break
        except (kc.Refused, OSError):
            time.sleep(0.5)
    kind = "org.keycloak.keys.KeyProvider"
    for realm in ("lab", "master"):
        old, home = me.admin(f"/components?type={kind}", realm=realm), me.admin("", realm=realm)["id"]
        for name, provider, config in (("sign", "ecdsa-generated", {"ecdsaEllipticCurveKey": ["P-384"]}), ("rsa", "rsa-generated", {}), ("hmac", "hmac-generated", {"algorithm": ["HS512"]}), ("aes", "aes-generated", {})):
            me.admin("/components", "POST", {"name": f"{name} {state['run']}", "providerId": provider, "providerType": kind, "parentId": home, "config": {"priority": ["200"], "enabled": ["true"], "active": ["true"], **config}}, realm=realm)
        for part in old:
            me.admin(f"/components/{part['id']}", "DELETE", realm=realm, fine=(404,))
    me.admin("/logout-all", "POST", {})
    for client in me.admin("/clients", realm="master"):
        if client["clientId"] == "setup":   # the account that ran the old sign-in service, whose key production had
            me.admin(f"/clients/{client['id']}", "DELETE", realm="master")
    closed = []
    for client in me.admin("/clients"):
        name = client["clientId"]
        if name in PARTS:
            folder = Path(f"/work/keys/{name}")
            folder.mkdir(parents=True, exist_ok=True)
            command("openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", str(folder / "key.pem"))
            command("openssl", "ec", "-in", str(folder / "key.pem"), "-pubout", "-out", str(folder / "key.pub"))
            client["attributes"] |= {"use.jwks.string": "true", "jwks.string": json.dumps({"keys": [kc.public((folder / "key.pub").read_text())]})}
            me.admin(f"/clients/{client['id']}", "PUT", client)
        elif client.get("clientAuthenticatorType") == "client-jwt" and client["enabled"]:   # its own service isn't back, so neither is its key
            me.admin(f"/clients/{client['id']}", "PUT", {**client, "enabled": False})
            closed.append(name)
    people = json.loads((OPEN / "hr/hr.json").read_text())
    works = {who for who, r in people.items() if not r.get("end") or r["end"] > stamp()[:10]}
    unknown, users = [], me.admin("/users?max=2000")
    for user in users:
        if user["enabled"] and user["username"] not in works:
            me.admin(f"/users/{user['id']}", "PUT", {**user, "enabled": False})
            unknown.append(user["username"])
    keep("/work/works.json", sorted(works))
    group = next((g["id"] for g in me.admin("/groups?max=200") if g["name"] == "identity-admin"), None)
    renewed = []
    for user in me.admin(f"/groups/{group}/members") if group else []:
        for held in me.admin(f"/users/{user['id']}/credentials"):
            me.admin(f"/users/{user['id']}/credentials/{held['id']}", "DELETE")
        code = secrets.token_hex(6)
        me.admin(f"/users/{user['id']}/reset-password", "PUT", {"type": "password", "temporary": False, "value": code})
        me.admin(f"/users/{user['id']}", "PUT", {**me.admin(f"/users/{user['id']}"), "requiredActions": ["webauthn-register-passwordless", "webauthn-register"]})
        note("/work/envelopes.jsonl", run=state["run"], who=user["username"], code=code)   # handed over in person
        renewed.append(user["username"])
    state["without a record"] = sorted(unknown)
    mark("every key and every administrator's sign-in is new", signing_keys=2, applications=2, administrators=renewed, closed_accounts=sorted(unknown), closed_programs=sorted(closed))
    ident = me.admin("/clients?clientId=recovery", realm="master")[0]["id"]
    me.admin(f"/clients/{ident}", "DELETE", realm="master")   # the account that did all this goes last


def application(name):
    at = SERVERS / name
    for file in (OPEN / "code").iterdir():
        if file.suffix in (".py", ".json"):
            shutil.copy(file, at / "code")
    for file in (OPEN / name).iterdir():
        shutil.copy(file, at / "state")
    works, accounts = set(load("/work/works.json", [])), at / f"state/{name}-accounts.json"
    kept = load(accounts, {})
    accounts.write_text(json.dumps({who: {"active": a["active"] and who in works} for who, a in kept.items()}))
    for file in ("key.pem", "key.pub"):
        shutil.copy(f"/work/keys/{name}/{file}", at / "keys")
    issue(at / "keys", "server", NAMES[name])
    sign(name, ["python", "-Bu", "/code/app.py"], {"APP": name}, name)
    answers(NAMES[name], 8443, 60)


def build(ask):
    name = ask.path.removeprefix("/build/")
    if name not in PARTS:
        raise No(404, f"there is code for {', '.join(PARTS)}")
    with turn:
        if not state.get("ready"):
            raise No(409, state.get("stopped") or "the copies aren't checked yet")
        bad = sorted(part for part in ({"directory", "keys", "hr", "code"} if name == "sign-in" else {name, "code"}) if part in state["found"])
        if bad:
            raise No(409, f"the scan found something in {', '.join(bad)}. Choose an earlier copy: {state['found'][bad[0]][0]}")
        if name != "sign-in" and "sign-in" not in state["built"]:
            raise No(409, "sign-in comes first, since every other service needs it")
        if name in state["built"]:
            raise No(409, f"{name} is built already. A new run starts it again")
        begun = time.time()
        mark(f"building {name}", by=ask.person)
        try:
            sign_in() if name == "sign-in" else application(name)
        except (No, OSError, subprocess.SubprocessError) as error:
            mark(f"{name} failed", why=str(error)[:300])
            raise
        state["built"].append(name)
        mark(f"{name} is built", seconds=round(time.time() - begun, 1))
        return {"built": name, "seconds": round(time.time() - begun, 1), "by hand": "nothing"}


def passed(ask):
    """The owner of a service says that its data is right. The service's own record has to show that one of its users opened it in this run."""
    name = ask.path.removeprefix("/passed/")
    if name not in state.get("built", []):
        raise No(409, f"{name} isn't built in this run")
    app = "leave" if name == "sign-in" else name   # whoever signs in to the leave system shows that sign-in works
    log = SERVERS / app / f"evidence/{app}.jsonl"
    seen = [json.loads(x) for x in log.read_text().splitlines()] if log.exists() else []
    opened = [x for x in seen if x["time"] >= stamp(state["began"]) and (x.get("event") == "signed in" if name == "sign-in" else x.get("answer") == "yes")]
    if not opened:
        raise No(409, f"{name}'s own record doesn't show that a user opened it in this run")
    state["passed"][name] = {"by": ask.person, "at": stamp(), "user": opened[-1]["who"], "opened": opened[-1].get("asked", "a sign-in"), "what": ask.body.get("what", "")}
    mark(f"{name} passed its test", by=ask.person, user=opened[-1]["who"])
    note("/work/restores.jsonl", run=state["run"], service=name, user=opened[-1]["who"], opened=opened[-1].get("asked", "a sign-in"), by=ask.person, minutes=round((time.time() - state["began"]) / 60, 1), copy=state["snapshot"])
    return state["passed"][name]


def release(ask):
    """Two people: the owner of the service and the incident's commander. Then the gate opens that one service, and only when what it needs is open."""
    name = ask.path.removeprefix("/release/")
    if name not in state.get("built", []) or name not in state["passed"]:
        raise No(409, f"{name} hasn't passed its test")
    if name != "sign-in" and "sign-in" not in state["released"]:
        raise No(409, "sign-in goes first, since every other service needs it")
    votes = state["votes"].setdefault(name, [])
    if ask.person not in votes:
        votes.append(ask.person)
        mark(f"{ask.person} releases {name}")
    if {"paul", "grace"} - set(votes):
        return {"service": name, "said yes": votes, "open": False, "waits for": sorted({"paul", "grace"} - set(votes))}
    call(f"{GATE}/open", "POST", {"service": name})
    if name not in state["released"]:
        state["released"].append(name)
        mark(f"{name} is back")
    return {"service": name, "said yes": votes, "open": True}


def report():
    """How long each service took and how much work is lost, beside what the business asked for."""
    at = {x["what"]: x for x in state.get("line", [])}
    rows = {}
    for name in PARTS:
        done = at.get(f"{name} is back") or at.get(f"{name} is built")
        source = "directory" if name == "sign-in" else name
        lost = (time.mktime(time.strptime(state["until"], "%Y-%m-%dT%H:%M:%SZ")) - time.mktime(time.strptime(state["taken"][source], "%Y-%m-%dT%H:%M:%SZ"))) / 60 if source in state.get("taken", {}) else None
        about = PLAN[source]
        rows[name] = {"state": "back" if f"{name} is back" in at else "built" if done else "waits", "minutes": round(done["after"] / 60, 1) if done else None, "rto_minutes": about["rto_minutes"],
                      "minutes of work lost": round(lost, 1) if lost is not None else None, "rpo_minutes": about["rpo_minutes"], "within both": bool(done and done["after"] / 60 <= about["rto_minutes"] and lost is not None and lost <= about["rpo_minutes"])}
    return {"run": state["run"], "chosen time": state["until"], "copy": state.get("snapshot"), "services": rows}


def answer(ask):
    if ask.program == "backup-vault":
        if ask.method == "PUT" and ask.path.startswith("/file/"):
            return take(ask)
        return {"/begin": begin, "/opened": opened}[ask.path](ask)
    who, may = ask.person, {"mei": ("state", "report", "build", "records", "clear"), "paul": ("state", "report", "passed", "release", "records"), "grace": ("state", "report", "release", "records"), "omar": ("state", "report", "records"), "nia": ("state",), "sol": ("state",)}
    what = ask.path.strip("/").split("/")[0]
    if what not in may.get(who, ()):
        raise No(403, f"{who} may not do this here")
    if what in ("report", "passed", "release") and not state["run"]:
        raise No(409, "no run has begun. The keepers open the vault and send the copies")
    if what == "state":
        return {k: v for k, v in state.items() if k != "began"}
    if what == "report":
        return report()
    if what == "records":
        file = Path("/work/restores.jsonl")
        return [json.loads(x) for x in file.read_text().splitlines()][-20:] if file.exists() else []
    if ask.method != "POST":
        raise No(405, "this one changes something, so it's a POST")
    if what == "clear":
        with turn:
            clear()
            state.update(run=None)
            keep(STATE, state)
        return {"empty": True}
    return {"build": build, "passed": passed, "release": release}[what](ask)


print("the clean room's pipeline is ready", flush=True)
serve(answer)
