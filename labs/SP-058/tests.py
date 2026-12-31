#!/usr/bin/env python3
"""Tries the thirteen steps of SP-058, each with the test the pattern gives for it. Run it with: lab test"""

import base64
import json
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
    ("rules", "Set rules for outside software", ""),
    ("fetch", "Fetch a package", "A real malware scanner. This one knows a single harmless test line"),
    ("update", "Check a supplier's update", "A rollout in stages"),
    ("change", "Submit code for review", "Signed commits"),
    ("install", "Install approved packages", ""),
    ("clean", "Build on a clean machine", ""),
    ("sign", "Sign the release", ""),
    ("approve", "Approve the release", ""),
    ("admit", "Verify, then run the release", ""),
    ("match", "Match new flaws to releases", "Today's real advisories. The lab reads a made-up one"),
    ("report", "Report unusual behaviour", "A sensor on the running system. SP-059's lab has one"),
    ("block", "Block the component", ""),
    ("rebuild", "Rebuild on clean machines", ""),
]
E, REPO = LAB / "evidence/sp-058", "shop/price-list"
LOCK = "greeting==1.4.0 --hash=sha256:"
CALL = """
import json, sys
from common import API, Caller, Refused
method, path, body = json.loads(sys.stdin.readline())
try:
    print(json.dumps([200, Caller("/me.pem", "/me-key.pem").ask(API + path, method, body)]))
except Refused as error:
    print(json.dumps([error.code, error.text]))
"""


def run(*args, stdin=None, timeout=60):
    try:
        out = subprocess.run(args, input=stdin, capture_output=True, text=True, timeout=timeout)
        return (out.stdout + out.stderr).strip()
    except subprocess.TimeoutExpired:
        return "timed out"


def person(who, *cmd, stdin=None):
    return run("env", "IN=SP-058", str(TOP / "lab"), "as", who, *cmd, stdin=stdin)


def release(who, *cmd):
    return person(who, "release", *cmd)


def api(who, method, path, body=None):
    """One call to the code server with that person's certificate: its code and its answer."""
    got = person(who, "python", "-c", CALL, stdin=json.dumps([method, path, body]) + "\n")
    try:
        return tuple(json.loads(got.splitlines()[-1]))
    except (ValueError, IndexError):
        return 0, got[-200:]


def text(data):
    return base64.b64encode(data.encode()).decode()


def propose(why, **files):
    """Ana proposes a change. Returns its number."""
    said = release("ana", "propose", why, *(f"{path}={content}" for path, content in files.items()))
    if not (number := re.search(r"change (\d+) is waiting", said)):
        raise RuntimeError(said[-300:])
    return number[1]


def built(event, since, seconds=90):
    """The first build of that kind that began after `since`, once it is over."""
    end = time.time() + seconds
    while time.time() < end:
        runs = [r for r in api("ana", "GET", f"repos/{REPO}/actions/runs?limit=10&event={event}")[1].get("workflow_runs", []) if r["id"] > since]
        if runs and runs[-1]["status"] == "completed":
            return runs[-1]
        time.sleep(1)
    raise RuntimeError("the build didn't finish")


def newest_run():
    return max((r["id"] for r in api("ana", "GET", f"repos/{REPO}/actions/runs?limit=5")[1].get("workflow_runs", [])), default=0)


def log(run_id):
    jobs = api("ana", "GET", f"repos/{REPO}/actions/runs/{run_id}/jobs")[1]["jobs"]
    return "\n".join(person("ana", "python", "-c", f"from common import *; print(Caller('/me.pem','/me-key.pem').send(API+'repos/{REPO}/actions/jobs/{j['id']}/logs').decode())") for j in jobs)


def signed(version, seconds=40):
    end = time.time() + seconds
    while time.time() < end:
        if re.search(rf"^{re.escape(version)} +signed", listed := release("ana", "list"), re.M):
            return True, listed
        time.sleep(1)
    return False, listed


def make_release(why):
    """A change by Ana, reviewed by Ravi, built and signed. Returns the version."""
    before = newest_run()
    propose(why, **{"price_list.py": (HERE / "seed/price-list/price_list.py").read_text().replace("tea\": 2.40", "tea\": 2.40, \"n" + str(time.time_ns()) + "\": 1.00")})
    said = release("ravi", "review", "last")
    if "is in" not in said:
        raise RuntimeError(said[-300:])
    done = built("push", before)
    if done["conclusion"] != "success":
        raise RuntimeError("the build failed: " + log(done["id"])[-300:])
    version = f"1.{done['run_number']}"
    ok, listed = signed(version)
    if not ok:
        raise RuntimeError(f"{version} wasn't signed: {listed[-200:]}")
    return version, done["head_sha"]


def fetched(name, version):
    return release("ana", "fetch", name, version)


def outside_rules():
    good = "approved" in fetched("greeting", "1.4.0")
    for name, version, why, what in (("greeting", "1.5.0", "days ago", "a package published today is refused"), ("tidy-table", "2.1", "licence", "one with a licence that the rules leave out is refused"),
                                     ("old-parser", "0.3", "no longer support", "one that its authors no longer support is refused")):
        said = fetched(name, version)
        record("Set rules for outside software", what, "refused" in said and why in said, said, good)
    at = api("noor", "GET", "repos/security/rules/contents/rules.json?ref=main")[1]
    change = {"branch": "main", "sha": at["sha"], "message": "Accept packages at once", "content": text(base64.b64decode(at["content"]).decode().replace('"minimum_age_days": 7', '"minimum_age_days": 0'))}
    code, said = api("noor", "PUT", "repos/security/rules/contents/rules.json", change)
    branch, _ = api("noor", "PUT", "repos/security/rules/contents/rules.json", {**change, "new_branch": f"try-{time.time_ns()}"})
    record("Set rules for outside software", "the architect can propose a new rule, and can't put it in force alone", code in (403, 422), said, branch == 200)


def outside_packages():
    good = "approved" in fetched("greeting", "1.4.0")
    for name, version, why, what in (("price-rules", "9.9", "package of ours", "a public package with the name of an internal one is refused"), ("round-cash", "1.2", "checksum differs", "a file that isn't the one the index describes is refused"),
                                     ("quick-dates", "3.0", "malware", "a package in which the scanner finds malware is refused"), ("colour-names", "1.0", "run its own code", "a package that runs code when it is installed is refused")):
        said = fetched(name, version)
        record("Fetch a package", what, "refused" in said and why in said, said, good)
    straight = person("ana", "python", "-c", "import socket; socket.create_connection(('public.osa.test', 8443), 4)")
    record("Fetch a package", "a developer's computer can't fetch from the public index itself", "imed out" in straight or "refused" in straight, straight, good)


def supplier():
    good = release("ana", "update", "till-printer", "2.3")
    bad = release("ana", "update", "till-printer", "2.4")
    record("Check a supplier's update", "an update with one file altered stays out", "refused" in bad and "signature" in bad, bad, "approved" in good)


def lock_file():
    row = api("ana", "GET", "packages/approved/pypi/greeting/1.4.0/files")[1]
    return LOCK + row[0]["sha256"]


def review():
    step, lock = "Submit code for review", lock_file()
    code, said = api("ana", "POST", f"repos/{REPO}/contents", {"branch": "main", "message": "Straight in", "files": [{"operation": "create", "path": f"note-{time.time_ns()}", "content": text("x")}]})
    before = newest_run()
    number = propose("Take the greeting from our registry", **{"requirements.lock": lock})
    alone, why = api("ana", "POST", f"repos/{REPO}/pulls/{number}/merge", {"Do": "merge"})
    own, reason = api("ana", "POST", f"repos/{REPO}/pulls/{number}/reviews", {"event": "APPROVED", "body": ""})
    let_in = release("ravi", "review", number)
    works = "is in" in let_in
    record(step, "a push straight to the main branch is refused", code in (403, 422), said, works)
    record(step, "so is a merge without a review", alone in (403, 405, 422), why, works)
    record(step, "and an approval of your own change", own in (403, 422), reason, works)
    first = built("push", before)
    record("Install approved packages", "a build with the right lock file installs from our own registry", first["conclusion"] == "success", log(first["id"])[-200:])


def altered_lock():
    before, lock = newest_run(), lock_file()
    propose("A wrong checksum", **{"requirements.lock": lock[:-4] + ("0000" if lock[-4:] != "0000" else "1111")})
    done = built("pull_request", before)
    said = log(done["id"])
    record("Install approved packages", "one altered checksum in the lock file stops the build before the package goes in", done["conclusion"] == "failure" and "THESE PACKAGES DO NOT MATCH THE HASHES" in said and "Successfully installed" not in said, said[-250:])


PROBE = """name: probe
on: pull_request
jobs:
  probe:
    runs-on: clean
    env: {TOKEN: "${{ github.token }}"}
    steps:
      - run: |
          echo "publishes: $(curl -s -m 4 -o /dev/null -w '%{http_code}' -T /etc/hostname https://x:$TOKEN@code.osa.test:8444/api/packages/shop/generic/price-list/0.1/x)"
          echo "left over: $(ls /tmp/left /work/left 2>/dev/null | wc -l)"
          echo "secrets: $(grep -rl LEFT-BY-A-JOB /tmp /work --include=left 2>/dev/null | wc -l)"
          echo LEFT-BY-A-JOB > /tmp/left; echo LEFT-BY-A-JOB > /work/left 2>/dev/null || true
          echo "wrote: $(ls /tmp/left | wc -l)"
          echo "joining token: $(cat /token/registration 2>&1 | tail -c 40)"
          echo "key service: $(curl -s -m 4 -o /dev/null -w '%{http_code}' https://keys.osa.test:8200/v1/sys/health)"
          echo "public index: $(curl -s -m 4 -o /dev/null -w '%{http_code}' https://public.osa.test:8443/advisories.json)"
          echo "code server: $(curl -s -m 4 -o /dev/null -w '%{http_code}' https://code.osa.test:8444/api/v1/version)"
"""


def clean():
    step, said = "Build on a clean machine", []
    for n in (1, 2):
        before = newest_run()
        propose(f"Look around, {n}", **{".gitea/workflows/probe.yml": PROBE})
        end = time.time() + 90
        while time.time() < end:  # the pull request starts the probe and the ordinary build
            runs = [r for r in api("ana", "GET", f"repos/{REPO}/actions/runs?limit=10")[1]["workflow_runs"] if r["id"] > before]
            if len(runs) >= 2 and all(r["status"] == "completed" for r in runs):
                break
            time.sleep(1)
        said.append("\n".join(log(r["id"]) for r in runs if "probe" in r["path"]))
    record(step, "a file that one build leaves is gone in the next, and so is its secret", "left over: 0" in said[1] and "secrets: 0" in said[1], said[1][-300:], "wrote: 1" in said[0])
    record(step, "a build can't read the token that lets a machine join the build service", "ermission denied" in said[0], said[0][-300:], "wrote: 1" in said[0])
    there = re.search(r"code server: (\d+)", said[0])
    record("Sign the release", "a build can't publish anything itself", "publishes: 401" in said[0] or "publishes: 403" in said[0], said[0][-300:], bool(there) and there[1] != "000")
    record(step, "a build reaches the code server, and neither the key service nor the internet", "key service: 000" in said[0] and "public index: 000" in said[0], said[0][-300:], bool(there) and there[1] != "000")


def verified(version, kind):
    """Checks a signature the way an auditor would: with the public key alone, and nothing of ours but the files."""
    script = f"""
import subprocess
from common import *
me, base = Caller('/me.pem', '/me-key.pem'), CODE + 'api/packages/shop/generic/price-list/{version}/'
for f in ('release.tar.gz', '{kind}.sig.json'):
    open('/tmp/' + f, 'wb').write(me.send(base + f))
import sys
open('/tmp/release.pub', 'w').write(sys.stdin.read())
got = subprocess.run(['cosign', 'verify-blob-attestation', '--key', '/tmp/release.pub', '--insecure-ignore-tlog', '--type', '{'slsaprovenance1' if kind == 'provenance' else 'cyclonedx'}', '--bundle', '/tmp/{kind}.sig.json', '/tmp/release.tar.gz'], capture_output=True, text=True, env={{'HOME': '/tmp', 'PATH': '/usr/local/bin:/usr/bin:/bin'}})
import base64
print(got.stderr[-120:], base64.b64decode(json.loads(open('/tmp/{kind}.sig.json').read())['dsseEnvelope']['payload']).decode()[:3000])
"""
    return person("ana", "python", "-c", script, stdin=(LAB / "sp-058/release.pub").read_text())


def releases():
    version, commit = make_release("A new price")
    made, parts = verified(version, "provenance"), verified(version, "sbom")
    record("Sign the release", "the last release's provenance has a valid signature and names the source commit", "Verified OK" in made and commit in made, made[:200])
    record("Sign the release", "its parts list has one too, and names the package inside", "Verified OK" in parts and "greeting" in parts, parts[:200])

    unapproved = release("ana", "run", version)
    release("ana", "approve", version)
    own = release("ana", "run", version)
    release("ravi", "approve", version)
    now = release("ana", "run", version)
    works = "running" in now
    record("Approve the release", "a release that nobody approved doesn't run", "nobody has approved" in unapproved, unapproved, works)
    record("Approve the release", "the approval of the person who wrote the change doesn't count", "doesn't count" in own, own, works)
    admit(version, commit, works)
    before = time.time()
    found = release("omar", "contains", "greeting", "1.4.0")
    told = release("omar", "flaws")
    record("Match new flaws to releases", "naming a component gives every release that has it, in seconds", f"release {version} has greeting 1.4.0" in found and time.time() - before < 60, found)
    record("Match new flaws to releases", "today's advisory leads to the same releases", "LAB-2026-0001" in told and f"release {version} has" in told, told)


def admit(version, commit, works):
    """Three releases that shouldn't run: one that nobody signed, one from another builder and one from another repository. The last two carry a
    real signature, made in the signer's own place, as somebody would who has taken it over."""
    step = "Verify, then run the release"
    for name, builder, repo, why, what in (("9.1", None, None, "nobody signed", "an unsigned release is refused"), ("9.2", "spiffe://osa.test/laptop", REPO, "another builder", "one from another builder is refused, although its signature is good"),
                                           ("9.3", "spiffe://osa.test/builder", "ana/price-list", "it came from", "so is one from another repository")):
        put_release(name, version, commit, builder, repo)
        release("ravi", "approve", name)
        said = release("ana", "run", name)
        record(step, what, "refused" in said and why in said, said, works)


def put_release(name, version, commit, builder, repo):
    """Puts a copy of a real release under another number, as somebody would who has taken over the signer's place in the registry."""
    signer = ["docker", "exec", "-i", "osa-sp-058-signer-1", "python", "-c", """
import json, os, subprocess, sys, tempfile
from common import *
name, version, commit, builder, repo = json.loads(sys.stdin.readline())
me = Caller('/run/id/svid.0.pem', '/run/id/svid.0.key')
base = CODE + 'api/packages/shop/generic/price-list/'
data = me.send(base + version + '/release.tar.gz')
me.put(base + name + '/release.tar.gz', data)
if builder:
    folder = tempfile.mkdtemp()
    open(folder + '/r.tar.gz', 'wb').write(data)
    json.dump({'buildDefinition': {'buildType': 'x', 'externalParameters': {'repository': repo, 'ref': 'refs/heads/main'}, 'resolvedDependencies': [{'uri': 'x', 'digest': {'gitCommit': commit}}]}, 'runDetails': {'builder': {'id': builder}}}, open(folder + '/p.json', 'w'))
    token = me.ask(KEYS + 'workloads/auth/cert/login', 'POST', {'name': 'release-signer'})['auth']['client_token']
    subprocess.run(['cosign', 'attest-blob', '--yes', '--key', 'hashivault://release', '--use-signing-config=false', '--tlog-upload=false', '--predicate', folder + '/p.json', '--type', 'slsaprovenance1', '--bundle', folder + '/s.json', folder + '/r.tar.gz'],
                   check=True, env={**os.environ, 'HOME': '/tmp', 'VAULT_ADDR': 'https://keys.osa.test:8200', 'VAULT_CACERT': '/lab/ca.pem', 'VAULT_NAMESPACE': 'workloads', 'VAULT_TOKEN': token})
    me.put(base + name + '/provenance.sig.json', open(folder + '/s.json', 'rb').read())
"""]
    return run(*signer, stdin=json.dumps([name, version, commit, builder, repo]) + "\n")


def forget():
    """Takes the made-up releases away again, and closes the changes that were only for a test."""
    for pull in api("ana", "GET", f"repos/{REPO}/pulls?state=open&limit=50")[1]:
        api("ana", "PATCH", f"repos/{REPO}/pulls/{pull['number']}", {"state": "closed"})
    for name in ("9.1", "9.2", "9.3"):
        run("docker", "exec", "osa-sp-058-signer-1", "python", "-c", f"from common import *; Caller('/run/id/svid.0.pem', '/run/id/svid.0.key').send(CODE + 'api/packages/shop/generic/price-list/{name}', 'DELETE')")


def blocked():
    step, before = "Block the component", newest_run()
    said = release("omar", "block", "greeting", "1.4.0", "LAB-2026-0001")
    again = fetched("greeting", "1.4.0")
    propose("Anything", **{"note.txt": str(time.time_ns())})
    done = built("pull_request", before)
    door = [json.loads(x) for x in (E / "door/door.jsonl").read_text().splitlines()]
    installs = [d for d in door if "/api/packages/approved/pypi/files/greeting/1.4.0/" in d["path"] and d["status"] == 200]
    record(step, "a build that needs a blocked component fails", "is blocked" in said and done["conclusion"] == "failure", log(done["id"])[-250:])
    record(step, "nobody can bring it in again", "refused" in again and "security operations blocked it" in again, again)
    record(step, "there is a list of every install of it", len(installs) > 1 and all(d["time"] and d["source"] for d in installs), installs[:1])
    at = api("omar", "GET", "repos/security/rules/contents/denied.json?ref=main")[1]
    api("omar", "PUT", "repos/security/rules/contents/denied.json", {"branch": "main", "sha": at["sha"], "message": "End of the exercise", "content": text("{}\n")})
    fetched("greeting", "1.4.0")


def rebuild():
    step, join = "Rebuild on clean machines", LAB / "sp-058/join"
    old = run("sudo", "cat", str(join / "builder/registration"))
    run("docker", "rm", "-f", "osa-sp-058-builder-1")
    run("sudo", "rm", "-f", str(join / "builder/registration"), str(join / "code/registration"))
    up = run(str(TOP / "lab"), "up", *(LAB / "current").read_text().split(), timeout=900)   # every lab that is up starts again, so with many of them it takes minutes
    if "Next:" not in up:
        raise RuntimeError("the lab didn't come up again: " + up[-300:])

    def joins(token):
        return run("docker", "run", "--rm", "-i", "--network", "osa-build", "--user", "0", "--entrypoint", "sh", "-v", f"{LAB}/network/hosts:/etc/hosts:ro", "-v", f"{LAB}/keys-service/certs/ca.pem:/etc/ssl/certs/ca-certificates.crt:ro",
                   "osa-builder:lab", "-c", "read -r t; cd /tmp; timeout 15 gitea-runner register --no-interactive --ephemeral --instance https://code.osa.test:8444 --name try --labels none:host --token \"$t\" 2>&1 | tail -2", stdin=token + "\n")
    new = run("sudo", "cat", str(join / "builder/registration"))
    was, now = joins(old), joins(new)
    record(step, "the token of the old build machines no longer lets a machine join", old != new and "uccess" not in was and "rror" in was, was, "uccess" in now)
    version, commit = make_release("The first one after the rebuild")
    record(step, "a new release from the new machines verifies", "Verified OK" in verified(version, "provenance"), up[-150:])


if __name__ == "__main__":
    start = time.time()
    for test in (outside_rules, outside_packages, supplier, review, altered_lock, clean, releases, blocked, rebuild, forget):
        guarded(test)
    sys.exit(finish(HERE, STEPS, {"gitea": "28.5.0", "gitea runner": "6.2.1", "cosign": "3.1.7", "openbao": "2.7.4", "spire": "1.17.0"}, start))
