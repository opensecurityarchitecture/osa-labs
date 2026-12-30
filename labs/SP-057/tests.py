#!/usr/bin/env python3
"""Tries the thirteen steps of SP-057, each with the test the pattern gives for it. Run it with: lab test"""

import concurrent.futures as cf
import datetime
import hashlib
import json
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOP = HERE.parent.parent
sys.path[:0] = [str(TOP / "base"), str(TOP / "services/identity")]
from results import LAB, finish, guarded, record  # noqa: E402
import register  # noqa: E402

STEPS = [
    ("ceremony", "Create the root key", "A hardware security module, and a witness or a video"),
    ("guard", "Protect the signing keys", "A FIPS 140-3 module, and a change of key on its schedule"),
    ("register", "Register each workload", ""),
    ("grant", "Give only the access needed", "" if (LAB / "sp-071").is_dir() else "A second person's approval of each new rule, which SP-071 adds"),
    ("prove", "Prove where the workload runs", ""),
    ("issue", "Issue a short-lived credential", ""),
    ("fetch", "Fetch a stored secret", ""),
    ("ask", "Call the service", "A key that can't leave its machine, such as one in a TPM"),
    ("check", "Verify the caller", ""),
    ("change", "Change stored secrets", ""),
    ("report", "Report unusual use", "The alert itself, and a person on the case that day"),
    ("sweep", "Search for leaked secrets", "Images and logs, and the alert to the owner"),
    ("cut", "Disable the compromised identity", ""),
]
IMAGE = "osa-service:lab"
CALLS, AUDIT = LAB / "evidence/sp-057/calls.jsonl", LAB / "evidence/keys/audit.log"
CALL = ["python", "/service.py", "call"]
GATED = (LAB / "sp-071").is_dir()  # with SP-071 beside this lab, no rule can be written by hand anywhere


def run(*args, stdin=None, timeout=60):
    try:
        out = subprocess.run(args, input=stdin, capture_output=True, text=True, timeout=timeout)
        return (out.stdout + out.stderr).strip()
    except subprocess.TimeoutExpired:
        return "timed out"


def workload(label, *cmd, zone="apps", image=IMAGE, more=()):
    """A container in one of the lab's zones that asks for an identity like any other."""
    return run("docker", "run", "--rm", "--network", f"osa-{zone}", *(["--label", f"osa.lab/service={label}"] if label else []), "--tmpfs", "/run/id:uid=10001,mode=0700",
               "-v", "osa-identity-socket:/run/spire:ro", "-v", f"{LAB}/network/hosts:/etc/hosts:ro", "-v", f"{LAB}/sp-057/ca.pem:/lab/ca.pem:ro", *more, image, *cmd)


def inside(service, *cmd, stdin=None):
    return run("docker", "exec", "-i", f"osa-sp-057-{service}-1", *cmd, stdin=stdin)


def person(who, *cmd, area="workloads"):
    """One of the lab's people, at their own desk."""
    return run("env", "IN=SP-057", f"AREA={area}", str(TOP / "lab"), "as", who, *cmd)


def vault(who, *cmd, area="workloads"):
    return person(who, "bao", *cmd, area=area)


def since(path, start):
    with open(path) as log:
        log.seek(start)
        return [json.loads(line) for line in log if line.startswith("{")]


def ceremony():
    step, log = "Create the root key", json.loads((LAB / "evidence/keys/ceremony.json").read_text())
    root = hashlib.sha256(ssl.PEM_cert_to_DER_cert(vault("mei", "read", "-field=certificate", "pki/cert/ca", area="") + "\n")).hexdigest()
    script = hashlib.sha256((TOP / "services/keys/ceremony.py").read_bytes()).hexdigest()
    ok = log["fingerprint"] == root and log["script"] == script and len(set(log["custodians"])) == 2
    record(step, "the log names the script, two custodians and the fingerprint of the root key in use", ok, log)


def guard():
    step = "Protect the signing keys"
    names, at = vault("mei", "list", "-format=json", "signing/keys", area=""), AUDIT.stat().st_size
    key = json.loads(names)[0]
    got = vault("mei", "read", f"signing/export/signing-key/{key}", area="")
    logged = [e for e in since(AUDIT, at) if e["type"] == "response" and e["request"].get("path") == f"signing/export/signing-key/{key}" and "error" in e["response"].get("data", {})]
    record(step, "an administrator who tries to export a signing key is refused", "not exportable" in got, got, len(json.loads(names)) > 0)
    record(step, "the attempt is in the audit log with the administrator's name", logged and logged[-1]["auth"]["display_name"] == "cert-mei", f"{len(logged)} records")
    # Whoever may write the rules could give themself the right to a key. So the keys sit outside the area Mei runs.
    rule = "path \"signing/*\" { capabilities = [\"read\", \"update\"] }"
    above, own = (vault("mei", "write", "sys/policies/acl/mine", f"policy={rule}", area=area) for area in ("", "workloads"))
    vault("mei", "delete", "sys/policies/acl/mine")
    record(step, "the administrator can't write a rule that opens the signing keys", "permission denied" in above, above, own.startswith("Success") or GATED)
    held = run("sudo", "find", str(LAB / "identity/data"), "-type", "f")
    record(step, "the identity service keeps no signing key on its own disk", "entries.sqlite3" in held and "key" not in held.replace("keys", ""), held)


def registered():
    step, today = "Register each workload", datetime.date.today()
    listed = json.loads((LAB / "sp-057/register.json").read_text())
    running = set(run("docker", "ps", "--filter", "name=osa-sp-057", "--filter", "label=osa.lab/service", "--format", '{{.Label "osa.lab/service"}}').split())
    good = [n for n in running if listed.get(n, {}).get("owner") and listed[n]["purpose"] and datetime.date.fromisoformat(listed[n]["review"]) > today]
    record(step, "every running workload has an owner, a purpose and a review date to come", len(running) >= 2 and set(good) == running, f"running {sorted(running)}, in order {sorted(good)}")
    try:
        register.register("SP-057", {"stray": {"purpose": "Nobody remembers", "environment": "lab"}}, today)
        said = "registered"
    except SystemExit as error:
        said = str(error)
    record(step, "a workload without an owner gets no identity", "no owner" in said and "stray" not in register.entries(), said, "orders" in register.entries())


def grant():
    step, at = "Give only the access needed", CALLS.stat().st_size
    may, may_not = inside("orders", *CALL, "GET", "/records"), inside("orders", *CALL, "DELETE", "/records")
    logged = [c for c in since(CALLS, at) if c["call"] == "DELETE /records" and c["result"] == 403 and c["caller"].endswith("/orders")]
    record(step, "the orders service calls a method it doesn't need, and is refused and logged", may_not.startswith("403") and logged, may_not, may.startswith("200"))
    probe = "import sys; sys.argv=['x']; sys.path.insert(0,'/'); import service as s; s.identity(); d=s.Database(); print(d.run('select count(*) from customer'))\ntry: d.link.run('delete from customer'); print('deleted')\nexcept Exception as e: print(e)"
    got = inside("records", "python", "-", stdin=probe)
    record(step, "the records service's own database account can read and can't delete", "permission denied" in got, got, "[[25]]" in got)


def prove():
    step = "Prove where the workload runs"
    known = workload("orders", *CALL, "GET", "/records").startswith("200")
    record(step, "a container that isn't registered gets no identity", "no identity issued" in (got := workload("", *CALL, "GET", "/records")), got, known)
    got = workload("orders", "api", "fetch", "x509", "-socketPath", "/run/spire/agent.sock", more=["--entrypoint", "/opt/spire/bin/spire-agent"], image=run("docker", "inspect", "-f", "{{.Config.Image}}", "osa-identity-agent-1"))
    record(step, "a container that claims to be the orders service, from another image, gets none", "no identity issued" in got, got, known)
    with tempfile.TemporaryDirectory() as folder:
        # A machine of our own making: the right name, signed by an authority that the issuer doesn't know
        run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-days", "1", "-subj", "/CN=vm-1", "-addext", "keyUsage=critical,digitalSignature",
            "-keyout", f"{folder}/machine-key.pem", "-out", f"{folder}/machine.pem")
        run("cp", str(LAB / "identity/machine/root.pem"), folder)
        agent = run("docker", "inspect", "-f", "{{.Config.Image}}", "osa-identity-agent-1")
        name = "osa-probe-machine"
        run("docker", "run", "-d", "--name", name, "--network", "osa-apps", "-u", "0:0", "--tmpfs", "/data", "--tmpfs", "/run/spire", "-v", f"{folder}:/keys:ro", "-v", f"{LAB}/network/hosts:/etc/hosts:ro",
            "-v", f"{TOP}/services/identity/agent.conf:/lab/agent.conf:ro", agent, "-config", "/lab/agent.conf")
        time.sleep(4)
        said = run("docker", "logs", name)
        run("docker", "rm", "-f", name)
    record(step, "a machine with a certificate from elsewhere is refused by the issuer", "attestation" in said and "unknown authority" in said, said[-230:], known)


def issue():
    """A copy of the orders identity that lasts half a minute, to see what happens after its time."""
    step = "Issue a short-lived credential"
    dates = inside("orders", "python", "-c", "import ssl;c=ssl._ssl._test_decode_cert('/run/id/svid.0.pem');print(ssl.cert_time_to_seconds(c['notAfter'])-ssl.cert_time_to_seconds(c['notBefore']))")
    record(step, "a new identity lasts minutes", 0 < float(dates) <= 330, f"{dates} s from start to end")
    image = run("docker", "image", "inspect", "-f", "{{.Id}}", IMAGE)
    register.issuer("entry", "create", "-entryID", "osa-short", "-parentID", register.PARENT, "-spiffeID", "spiffe://osa.test/orders", "-dns", "orders.osa.test", "-x509SVIDTTL", "30",
                    "-selector", "docker:label:osa.lab/service:short", "-selector", f"docker:image_config_digest:{image}")
    try:
        got = workload("short", "sh", "-c", "for i in $(seq 30); do python /service.py call GET /records > /tmp/first; grep -q ^200 /tmp/first && break; sleep 1; done; cat /tmp/first; sleep 34; python /service.py call GET /records --as-is")
    finally:
        register.issuer("entry", "delete", "-entryID", "osa-short")
    first, _, later = got.partition("\n")
    record(step, "the same identity is refused after its time", "expired" in later.lower(), later, first.startswith("200"))


def fetch():
    step, at = "Fetch a stored secret", AUDIT.stat().st_size
    probe = "import sys; sys.path.insert(0,'/'); import service as s; s.identity(); d=s.Database(); d.connect(); print(d.link.user if isinstance(d.link.user,str) else d.link.user.decode(), d.link.password if isinstance(d.link.password,str) else d.link.password.decode())"
    account, password = inside("records", "python", "-", stdin=probe).split()[-2:]
    look = f"grep -rlF -e '{password}' /run /tmp /evidence /rules /lab /service.py 2>/dev/null; env | grep -F -e '{password}'; echo end"
    disk = inside("records", "sh", "-c", look)
    settings = run("docker", "inspect", "osa-sp-057-records-1") + run("docker", "history", "--no-trunc", IMAGE)
    record(step, "the database password isn't in the service's files, settings or image", disk == "end" and password not in settings, disk, len(password) > 15 and "ROLE=records" in settings)
    read = [e for e in since(AUDIT, at) if e["type"] == "response" and e["request"].get("path") == "database/creds/records"]
    record(step, "the read is in the audit log with the identity that made it", read and "records" in read[-1]["auth"]["display_name"], f"{len(read)} reads for {account[:12]}")


def ask():
    step = "Call the service"
    for _ in range(5):   # the connection can end before the caller has read why. Then it asks again
        got = workload("", "python", "-c", "import ssl,urllib.request as u; c=ssl._create_unverified_context(); print(u.urlopen('https://records.osa.test:8443/records',context=c,timeout=5).read())")
        if "connection reset" not in got.lower():
            break
    record(step, "a caller without a certificate is refused", "certificate required" in got.lower(), got[-200:], inside("orders", *CALL, "GET", "/records").startswith("200"))
    with tempfile.TemporaryDirectory() as folder:
        for file in ("svid.0.pem", "svid.0.key", "bundle.0.pem"):
            Path(folder, file).write_text(inside("orders", "cat", f"/run/id/{file}") + "\n")
        os.chmod(folder, 0o755)
        copied = ["-v", f"{folder}:/run/copy:ro"]
        use = "cp /run/copy/* /run/id/ && python /service.py call GET /records --as-is"
        alone = workload("", "sh", "-c", "cp /run/copy/svid.0.pem /run/copy/bundle.0.pem /run/id/; python - <<'E'\nimport ssl\nc=ssl.create_default_context()\ntry: c.load_cert_chain('/run/id/svid.0.pem'); print('loaded')\nexcept Exception as e: print('refused:', e)\nE", more=copied)
        both = workload("", "sh", "-c", use, more=copied)
        away = workload("", "sh", "-c", use, zone="admin", more=copied)
    record(step, "a copied certificate is no use without its key", alone.startswith("refused"), alone, both.startswith("200"))
    record(step, "a copied certificate and key are no use from another zone, because the firewall lets only the applications in", "timed out" in away or "TimeoutError" in away, away, both.startswith("200"))


def check():
    step, at = "Verify the caller", CALLS.stat().st_size
    known = inside("orders", *CALL, "GET", "/records").startswith("200")
    other = inside("records", *CALL, "GET", "/records")
    logged = [c for c in since(CALLS, at) if c["caller"] == "spiffe://osa.test/records" and c["result"] == 403]
    record(step, "a caller with a good identity that isn't on the list is refused and logged", other.startswith("403") and logged, other, known)
    with tempfile.TemporaryDirectory() as folder:
        run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-days", "1", "-subj", "/CN=orders.osa.test", "-addext", "subjectAltName=URI:spiffe://osa.test/orders",
            "-keyout", f"{folder}/svid.0.key", "-out", f"{folder}/svid.0.pem")
        Path(folder, "bundle.0.pem").write_text((LAB / "keys-service/certs/identity-root.pem").read_text())
        run("chmod", "-R", "a+rX", folder)
        got = workload("", "sh", "-c", "cp /run/copy/* /run/id/ && python /service.py call GET /records --as-is", more=["-v", f"{folder}:/run/copy:ro"])
    time.sleep(1)
    refused = [c for c in since(CALLS, at) if c["call"] == "connect"]
    record(step, "a certificate with the right name from another authority is refused and logged", got.startswith("refused") and refused, f"{got} | {refused[-1:]}", known)


def change():
    """Every password is taken back while the service answers calls."""
    step, results, stop = "Change stored secrets", [], threading.Event()
    probe = "import sys; sys.path.insert(0,'/'); import service as s; s.identity(); d=s.Database(); d.connect(); f=lambda v: v if isinstance(v,str) else v.decode(); print(f(d.link.user), f(d.link.password))"
    user, password = inside("records", "python", "-", stdin=probe).split()[-2:]
    login = f"import pg8000.native,ssl\ntry:\n c=pg8000.native.Connection('{user}',host='db.osa.test',database='shop',password='{password}',ssl_context=ssl.create_default_context(cafile='/lab/ca.pem')); print('in')\nexcept Exception as e: print('refused', str(e)[:90])"
    before = inside("records", "python", "-", stdin=login)

    def caller():
        while not stop.is_set():
            results.append(inside("orders", *CALL, "GET", "/records", "--as-is"))

    thread = threading.Thread(target=caller)
    thread.start()
    time.sleep(2)
    said = vault("omar", "lease", "revoke", "-prefix", "database/creds/records")
    time.sleep(5)
    stop.set()
    thread.join()
    after = inside("records", "python", "-", stdin=login)
    record(step, "every call succeeds while all the passwords change", len(results) > 8 and all(r.startswith("200") for r in results), f"{sum(r.startswith('200') for r in results)} of {len(results)}; {said[:80]}")
    record(step, "the old password is refused afterwards", after.startswith("refused"), after, before == "in")


def report():
    step, at, new = "Report unusual use", CALLS.stat().st_size, f"{os.environ.get('LAB_NET', '10.77')}.20.99"
    workload("orders", *CALL, "GET", "/records", more=["--ip", new])
    seen = {c["source"] for c in since(CALLS, at) if c["caller"].endswith("/orders")}
    usual = run("docker", "inspect", "-f", '{{(index .NetworkSettings.Networks "osa-apps").IPAddress}}', "osa-sp-057-orders-1")
    record(step, "a use of the orders identity from a new address is in the log, with the identity and the address", new in seen and new != usual, f"usual {usual}, seen {sorted(seen)}")


def sweep():
    step, trivy = "Search for leaked secrets", LAB / "bin/trivy"
    with tempfile.TemporaryDirectory() as folder:
        Path(folder, "clean.py").write_text("password = open('/run/secret').read()\n")
        scan = [str(trivy), "fs", "--scanners", "secret", "--offline-scan", "--skip-version-check", "--quiet", "--format", "json", folder]
        clean = json.loads(run(*scan)).get("Results")
        fake = "AKIA" + hashlib.sha256(os.urandom(16)).hexdigest().upper().translate(str.maketrans("0189", "ABCD"))[:16]
        Path(folder, "settings.py").write_text(f'AWS_ACCESS_KEY_ID = "{fake}"\n')
        for args in (["init", "-q"], ["add", "."], ["-c", "user.name=Ana", "-c", "user.email=ana@osa.test", "commit", "-qm", "Settings"]):
            run("git", "-C", folder, *args)
        found = [(r["Target"], s["RuleID"], s["StartLine"]) for r in json.loads(run(*scan)).get("Results") or [] for s in r.get("Secrets") or []]
        author = run("git", "-C", folder, "log", "-1", "--format=%an", "--", "settings.py")
    record(step, "a made-up key in a repository is found, with the file, the line and who committed it", ("settings.py", "aws-access-key-id", 1) in found and author == "Ana", f"{found} by {author}", not clean)


def cut():
    step, at, start = "Disable the compromised identity", CALLS.stat().st_size, time.time()
    before = inside("orders", *CALL, "GET", "/records")
    try:
        register.disable("SP-057", "orders")
        old = inside("orders", *CALL, "GET", "/records", "--as-is")
        took = time.time() - start
        logged = [c for c in since(CALLS, at) if c["caller"].endswith("/orders") and c["result"] == 403]
        while time.time() - start < 30 and "no identity issued" not in (new := workload("orders", *CALL, "GET", "/records")):
            time.sleep(1)
        waited = time.time() - start
    finally:
        register.register("SP-057", register.workloads_of("SP-057"), datetime.date.today())
    record(step, "the service refuses the identity it accepted a moment ago, and logs the refusal", old.startswith("403") and logged, f"{old} after {took:.0f} s", before.startswith("200"))
    record(step, "the issuer gives it no new one", "no identity issued" in new, f"{new} after {waited:.0f} s", before.startswith("200"))
    until = time.time() + 40
    while time.time() < until and not (back := workload("orders", *CALL, "GET", "/records")).startswith("200"):
        time.sleep(1)
    record(step, "registered again, it works again", back.startswith("200"), back)


def closed():
    """The key service restarts, and comes back closed."""
    step = "Create the root key"
    run("docker", "restart", "-t", "2", "osa-keys-keys-1")
    time.sleep(2)

    def opens(who):
        return json.loads(person(who, "sh", "-c", "bao operator unseal -format=json $(cat /part)"))

    calls = inside("orders", *CALL, "GET", "/records", "--as-is")
    one = opens("nia")
    two = opens("sol")
    record(step, "after a restart one custodian can't open the key service, and two can", one["sealed"] and not two["sealed"], f"after one: sealed {one['sealed']}; after two: sealed {two['sealed']}")
    record("Fetch a stored secret", "the service goes on answering while the key service is closed", calls.startswith("200"), calls)


if __name__ == "__main__":
    begun = time.time()
    # These only look, or work on copies of their own. The slow one waits for an identity to run out.
    with cf.ThreadPoolExecutor(3) as pool:
        list(pool.map(guarded, [issue, ceremony, guard, registered, grant, prove, fetch, ask, check, report, sweep]))
    # These take something away from everyone, so they run one after another.
    for test in (change, cut, closed):
        guarded(test)
    versions = {"openbao": "2.7.4", "spire": "1.17.0"}
    sys.exit(finish(HERE, STEPS, versions, begun))
