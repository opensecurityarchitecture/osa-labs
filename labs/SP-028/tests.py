#!/usr/bin/env python3
"""Tries the sixteen steps of SP-028, each with the test the pattern gives for it. Run it with: lab test"""

import base64
import json
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOP = HERE.parent.parent
sys.path.insert(0, str(TOP / "base"))
from results import LAB, finish, guarded, record  # noqa: E402

STEPS = [
    ("rules", "Restrict pipeline changes", ""),
    ("pin", "Approve and pin every action", "A lock file for the actions that an action calls. This lab's one action calls none"),
    ("roles", "Assign one role to each job", ""),
    ("submit", "Submit the change for review", "A passkey. People sign in with a certificate here"),
    ("test", "Test changes without secrets", "Code scanners"),
    ("clean-build", "Build on a clean machine", "A signed image for the build machine"),
    ("sign", "Sign the release", ""),
    ("store", "Store one unchangeable copy", "A staging environment"),
    ("approve", "Approve major releases", ""),
    ("credential", "Get a short-lived credential", ""),
    ("deploy", "Verify, then deploy the release", ""),
    ("drift", "Detect drift from the code", ""),
    ("log", "Send logs off the platform", "Storage that refuses changes in hardware or by contract"),
    ("investigate", "Investigate unusual activity", "A person on the case that day"),
    ("revoke", "Revoke all pipeline credentials", ""),
    ("replace", "Replace suspect releases", "A recovery time of your own"),
]
E, INFRA, PRICES = LAB / "evidence/sp-028", "shop/infrastructure", "shop/price-list"
FLOWS = ".gitea/workflows/"
ended = []
CALL = """
import json, sys
from common import API, Caller, Refused
method, path, body = json.loads(sys.stdin.readline())
try:
    print(json.dumps([200, Caller("/me.pem", "/me-key.pem").ask(path if path.startswith("https") else API + path, method, body)]))
except Refused as error:
    print(json.dumps([error.code, error.text]))
"""


def run(*args, stdin=None, timeout=100):
    try:
        out = subprocess.run(args, input=stdin, capture_output=True, text=True, timeout=timeout)
        return (out.stdout + out.stderr).strip()
    except subprocess.TimeoutExpired:
        return "timed out"


def person(who, *cmd, stdin=None):
    return run("env", "IN=SP-028", str(TOP / "lab"), "as", who, *cmd, stdin=stdin)


def pipeline(who, *cmd):
    return person(who, "pipeline", *cmd)


def api(who, method, path, body=None):
    """One call with that person's certificate: its code and its answer."""
    got = person(who, "python", "-c", CALL, stdin=json.dumps([method, path, body]) + "\n")
    try:
        return tuple(json.loads(got.splitlines()[-1]))
    except (ValueError, IndexError):
        return 0, got[-200:]


def text(data):
    return base64.b64encode(data.encode()).decode()


def wait(check, seconds=60):
    end = time.time() + seconds
    while not (got := check()) and time.time() < end:
        time.sleep(1)
    return got


def lines(path):
    return [json.loads(x) for x in (E / path).read_text().splitlines()] if (E / path).exists() else []


def propose(who, why, **files):
    said = pipeline(who, "propose", why, *(f"{path}={content}" for path, content in files.items()))
    if not (number := re.search(r"change (\d+) is waiting", said)):
        raise RuntimeError(said[-300:])
    return number[1]


def gate(number, seconds=30, repo=INFRA):
    """The gate's newest answer about one change."""
    sha = api("ana", "GET", f"repos/{repo}/pulls/{number}")[1]["head"]["sha"]
    said = wait(lambda: [g for g in lines("gate/gate.jsonl") if g["commit"] == sha], seconds)
    return (said[-1]["answer"], said[-1]["why"]) if said else ("nothing", "the gate said nothing")


def runs(repo=INFRA, **match):
    got = api("ana", "GET", f"repos/{repo}/actions/runs?limit=30")[1]["workflow_runs"]
    return [r for r in got if all(r[k] == v for k, v in match.items())]


def newest(repo=INFRA):
    return max((r["id"] for r in runs(repo)), default=0)


def finished(flow, since, seconds=100, repo=INFRA):
    """The first run of a workflow that began after `since`, once it is over, with its log."""
    done = wait(lambda: [r for r in runs(repo) if r["id"] > since and r["path"].split("@")[0].endswith(flow) and r["status"] == "completed"], seconds)
    if not done:
        raise RuntimeError(f"{flow} didn't finish")
    return done[-1], log(done[-1]["id"], repo)


def log(ident, repo=INFRA):
    jobs = api("ana", "GET", f"repos/{repo}/actions/runs/{ident}/jobs")[1]["jobs"]
    return "\n".join(person("ana", "python", "-c", f"from common import *; print(Caller('/me.pem','/me-key.pem').send(API+'repos/{repo}/actions/jobs/{j['id']}/logs').decode())") for j in jobs)


def close(number):
    api("ana", "PATCH", f"repos/{INFRA}/pulls/{number}", {"state": "closed"})


def seed(path):
    """A file as main has it now."""
    return base64.b64decode(api("ana", "GET", f"repos/{INFRA}/contents/{path}?ref=main")[1]["content"]).decode()


def on_branch(flow, body, who="ana"):
    """Puts a workflow on a branch of its own, without a proposal."""
    name = f"try-{time.time_ns()}"
    code, said = api(who, "POST", f"repos/{INFRA}/contents", {"branch": "main", "new_branch": name, "message": f"Try {flow}", "files": [{"operation": "create", "path": FLOWS + flow, "content": text(body)}]})
    if code != 200:
        raise RuntimeError(str(said)[-200:])
    return name


def job(name, on, *steps):
    return f"name: {name}\non: {on}\njobs:\n  {name}:\n    runs-on: clean\n    env: {{TOKEN: \"${{{{ github.token }}}}\"}}\n    steps:\n" + "".join(steps)


def sh(script):
    return "      - run: |\n" + "".join(f"          {x}\n" for x in script.strip().splitlines())


def role(name):
    use = re.search(r"uses: (\S+)", seed(FLOWS + "apply.yml"))[1]
    return f"      - uses: {use}\n        with: {{role: {name}}}\n"


# The steps -------------------------------------------------------------------------------------------------------------

def rules():
    step = "Restrict pipeline changes"
    at = api("mei", "GET", f"repos/{INFRA}/contents/{FLOWS}apply.yml?ref=main")[1]
    body = {"branch": "main", "sha": at["sha"], "message": "Straight in", "content": text(seed(FLOWS + "apply.yml") + "# a line more\n")}
    code, said = api("mei", "PUT", f"repos/{INFRA}/contents/{FLOWS}apply.yml", body)
    branch, _ = api("mei", "PUT", f"repos/{INFRA}/contents/{FLOWS}apply.yml", {**body, "new_branch": f"try-{time.time_ns()}"})
    record(step, "the platform engineer can't push a workflow change straight to the main branch", code in (403, 422), said, branch == 200)
    number = propose("ana", "A line in the workflow", **{FLOWS + "apply.yml": seed(FLOWS + "apply.yml") + "# a line more\n"})
    alone = pipeline("ravi", "review", number)
    record(step, "a colleague's approval isn't enough for a workflow file", "it waits" in alone and "platform engineer" in alone, alone)
    record(step, "the code owner's approval lets it in", "is in" in (said := pipeline("mei", "review", number)), said)


def pin():
    step, use = "Approve and pin every action", re.search(r"uses: (\S+)", seed(FLOWS + "apply.yml"))[1]
    unlisted = re.sub("[0-9a-f]{40}", api("ana", "GET", "repos/approved-actions/get-role/branches/main")[1]["commit"]["id"], use)
    for name, what in ((use.split("@")[0] + "@v1", "an action called by its tag"), (use.split("@")[0] + "@main", "an action called by its branch"), (unlisted, "an action at a commit that isn't on the list")):
        since = newest()
        number = propose("ana", f"Use {what}", **{FLOWS + "handy.yml": job("handy", "pull_request", f"      - uses: {name}\n        with: {{role: plan}}\n")})
        done, said = finished("handy.yml", since)
        answer = gate(number)
        record(step, f"{what} is refused by the gate, and its run fails", answer[0] == "failure" and done["conclusion"] == "failure", (answer, said[-200:]))
        close(number)


def roles():
    step, since = "Assign one role to each job", newest()
    on_branch("wish.yml", job("wish", "push", role("deploy")))
    done, said = finished("wish.yml", since)
    record(step, "a job on a feature branch can't get the role that deploys", done["conclusion"] == "failure" and "may not take the role deploy" in said, said[-250:])
    since = newest()
    on_branch("apply.yml.copy.yml", job("copy", "push", role("plan")))
    done, said = finished("apply.yml.copy.yml", since)
    record(step, "nor the one that only reads", done["conclusion"] == "failure" and "may not take the role plan" in said, said[-250:])


def submit():
    step = "Submit the change for review"
    number = propose("ana", "A note", **{"note.txt": str(time.time_ns())})
    own, why = api("ana", "POST", f"repos/{INFRA}/pulls/{number}/reviews", {"event": "APPROVED", "body": ""})
    record(step, "nobody can approve their own change", own in (403, 422), why)
    pull = api("ravi", "GET", f"repos/{INFRA}/pulls/{number}")[1]
    said = api("ravi", "POST", f"repos/{INFRA}/pulls/{number}/reviews", {"event": "APPROVED", "commit_id": pull["head"]["sha"], "body": ""})[0]
    api("ana", "POST", f"repos/{INFRA}/contents", {"branch": pull["head"]["ref"], "message": "One more thing", "files": [{"operation": "create", "path": f"late-{time.time_ns()}", "content": text("x")}]})
    wait(lambda: gate(number)[0] == "success", 20)
    code, why = wait(lambda: (got := api("ana", "POST", f"repos/{INFRA}/pulls/{number}/merge", {"Do": "merge"})) and "approvals" in str(got[1]) and got, 40) or (0, "it never named the approvals")
    record(step, "a commit after the approval cancels it", said == 200 and code == 405, why)
    close(number)


FORK = """
echo "secrets: $(env | grep -ciE 'secret|password|_key=')"
echo "cache: ${ACTIONS_CACHE_URL:-none}"
echo "key service: $(curl -s -m 4 -o /dev/null -w '%{http_code}' https://keys.osa.test:8200/v1/sys/health)"
echo "orders: $(curl -s -m 4 -o /dev/null -w '%{http_code}' https://orders.osa.test:8443/)"
echo "code server: $(curl -s -m 4 -o /dev/null -w '%{http_code}' https://code.osa.test:8444/api/v1/version)"
echo "writes: $(curl -s -m 6 -o /dev/null -w '%{http_code}' -X POST -H "Authorization: token $TOKEN" -H 'Content-Type: application/json' -d '{"new_branch_name": "from-a-fork", "old_branch_name": "main"}' https://code.osa.test:8444/api/v1/repos/shop/infrastructure/branches)"
"""


def fork():
    step, since = "Test changes without secrets", newest()
    api("ravi", "DELETE", "repos/ravi/infrastructure")
    code, said = api("ravi", "POST", f"repos/{INFRA}/forks", {})
    if code != 200:
        raise RuntimeError(str(said)[-200:])
    wait(lambda: api("ravi", "GET", "repos/ravi/infrastructure/contents/settings.json")[0] == 200, 20)
    api("ravi", "POST", "repos/ravi/infrastructure/contents", {"branch": "main", "new_branch": "outside", "message": "From outside", "files": [{"operation": "create", "path": FLOWS + "outside.yml", "content": text(job("outside", "pull_request", sh(FORK), role("deploy")))}]})
    number = api("ravi", "POST", f"repos/{INFRA}/pulls", {"title": "From a fork", "head": "ravi:outside", "base": "main"})[1]["number"]
    held = wait(lambda: [r for r in runs() if r["id"] > since and r["path"].split("@")[0].endswith("outside.yml")], 20)
    time.sleep(5)
    early = [r for r in runs() if r["id"] == held[0]["id"]][0]["status"] if held else "no run"
    let = api("mei", "POST", f"repos/{INFRA}/actions/runs/{held[0]['id']}/approve")[0] if held else 0
    done, said = finished("outside.yml", since)
    record(step, "a job from a fork waits until the platform engineer lets it start", early not in ("completed", "in_progress", "no run") and let == 200, (early, let))
    works = re.search(r"code server: (200|403)", said) is not None
    record(step, "a job from a fork sees no secret", "secrets: 0" in said, said[-400:], works)
    record(step, "it has no release cache to write to", "cache: none" in said, said[-400:], works)
    record(step, "it can't reach the internal services", "key service: 000" in said and "orders: 000" in said, said[-400:], works)
    record(step, "its token can't write to the repository", re.search(r"writes: (401|403|404)", said) is not None, said[-400:], works)
    record(step, "and it can't get a role in production", "refused:" in said and done["conclusion"] == "failure", said[-250:])
    close(number)
    api("ravi", "DELETE", "repos/ravi/infrastructure")


INSIDE = """
import base64, json, sys, time
from common import *
me = Caller("/run/id/svid.0.pem", "/run/id/svid.0.key")
"""
MINT = INSIDE + """
import importlib.util
spec = importlib.util.spec_from_file_location("tokens", "/tokens.py"); t = importlib.util.module_from_spec(spec); spec.loader.exec_module(t); t.me = me
now, claims = int(time.time()), json.loads(sys.argv[1])
claims = {"iss": t.ISSUER, "aud": "production", "iat": now, "nbf": now - 5, "exp": now + 300, "jti": "exercise", "run": "0", "commit": "0" * 40, **claims}
claims.setdefault("sub", "exercise")
kid = t.published()["kid"]
text = t.plainly({"alg": "ES384", "typ": "JWT", "kid": kid}) + "." + t.plainly(claims)
got = t.keys("sign/job-statements/sha2-384", {"input": base64.b64encode(text.encode()).decode(), "marshaling_algorithm": "jws", "key_version": int(kid)})
print(text + "." + got["signature"].split(":")[-1])
"""
APPLY = {"repository": INFRA, "ref": "refs/heads/main", "workflow": "apply.yml", "event": "push"}
ASK = """
import json, ssl, sys, urllib.error, urllib.request
trust = ssl.create_default_context(cafile="/etc/ssl/certs/ca-certificates.crt")
path, body, session = json.loads(sys.stdin.readline())
request = urllib.request.Request("https://production.osa.test:8443" + path, data=json.dumps(body).encode() if body is not None else None, headers={"Authorization": "Bearer " + session} if session else {})
try:
    print(json.dumps([200, json.loads(urllib.request.urlopen(request, context=trust, timeout=60).read())]))
except urllib.error.HTTPError as error:
    print(json.dumps([error.code, json.loads(error.read())["why"]]))
"""


def statement(**claims):
    """A true statement for a job that the tests make up, signed as the token service signs it."""
    return run("docker", "exec", "osa-sp-028-tokens-1", "python", "-c", MINT, json.dumps({**APPLY, **claims})).splitlines()[-1]


def production(path, body=None, session=None):
    """A call from the build zone, as a job makes it."""
    got = run("docker", "run", "--rm", "-i", "--network", "osa-build", "-v", f"{LAB}/network/hosts:/etc/hosts:ro", "-v", f"{LAB}/keys-service/certs/ca.pem:/etc/ssl/certs/ca-certificates.crt:ro",
              "--entrypoint", "python", "osa-builder:lab", "-c", ASK, stdin=json.dumps([path, body, session]) + "\n")
    try:
        return tuple(json.loads(got.splitlines()[-1]))
    except (ValueError, IndexError):
        return 0, got[-200:]


def session(role="deploy", **claims):
    code, got = production("/session", {"role": role, "statement": statement(**claims)})
    return got["session"] if code == 200 else f"refused: {got}"


def merge(who, why, **files):
    """A change that goes the whole way. Returns the id of the last run before it."""
    since = newest()
    number = propose("ana", why, **files)
    said = pipeline(who, "review", number)
    if "is in" not in said:
        raise RuntimeError(said[-300:])
    return since


def major():
    step = "Approve major releases"
    want = json.loads(seed("settings.json"))
    want["backups"] = "weekly" if want["backups"] == "daily" else "daily"
    number = propose("ana", "[routine] backups", **{"settings.json": json.dumps(want, indent=2) + "\n"})
    alone = pipeline("ravi", "review", number)
    record(step, "calling it routine changes nothing: it waits for the service owner", "it waits" in alone and "major release" in alone, alone)
    code, why = api("ana", "POST", f"repos/{INFRA}/pulls/{number}/reviews", {"event": "APPROVED", "body": ""})
    record(step, "and its author can't approve it", code in (403, 422), why)
    kept = wait(lambda: [e for e in lines("archive/events.jsonl") if e["who"] == "ana" and e["path"].endswith(f"/pulls/{number}/reviews") and e["status"] >= 400], 20)
    record(step, "both refusals are on record", bool(kept) and any(g["change"] == int(number) and g["answer"] == "pending" for g in lines("gate/gate.jsonl")), kept)
    since, said = newest(), pipeline("ines", "review", number)
    record(step, "the service owner approves, and can't let it in as well", "you may approve and not let it in" in said, said)
    record(step, "the author lets it in once it is approved", "is in" in (said := pipeline("ana", "merge", number)), said)
    done, said = finished("apply.yml", since)
    now = api("mei", "GET", "https://production.osa.test:8443/")[1]
    record("Verify, then deploy the release", "a job takes the approved change to production", done["conclusion"] == "success" and now["settings"] == want, said[-200:])


def run_out(short, begun, first):
    """Watches one session until it ends, while other tests go on."""
    wait(lambda: production("/", session=short)[0] == 403, 150)
    code, why = production("/", session=short)
    ended.append((code, why, time.time() - begun, first))


def credential():
    step = "Get a short-lived credential"
    good = session()
    works = production("/", session=good)[0] == 200
    for claims, what in (({"aud": "keys"}, "a statement meant for another service is refused"), ({"iss": "https://elsewhere.test"}, "so is one from another issuer"), ({"exp": int(time.time()) - 1}, "and one that has run out")):
        said = session(**claims)
        record(step, what, said.startswith("refused"), said, works)
    head, claims, signature = statement().split(".")
    code, why = production("/session", {"role": "deploy", "statement": ".".join((head, base64.urlsafe_b64encode(json.dumps({**json.loads(base64.urlsafe_b64decode(claims + "===")), "workflow": "other.yml"}).encode()).decode().rstrip("="), signature))})
    record(step, "a statement altered after it was signed is refused", code == 403 and "signature" in str(why), why, works)
    short = session("plan", workflow="drift.yml", event="schedule")
    threading.Thread(target=run_out, args=(short, time.time(), production("/", session=short)[0]), daemon=True).start()
    stored = run("docker", "exec", "osa-sp-058-code-1", "sh", "-c", "for r in orgs/shop repos/shop/infrastructure repos/shop/price-list; do for k in secrets variables; do echo \"$k $(wget -qO- --header 'X-WEBAUTH-USER: setup' http://127.0.0.1:3000/api/v1/$r/actions/$k 2>&1 | head -c 60)\"; done; done")
    record(step, "the code server stores no key for a job", stored.count("[]") + stored.count("404") + stored.count('"total_count":0') >= 6, stored)


def through_code(version):
    """A release goes to production the way everything does: a change, a review and a job. Returns what production runs then."""
    since = newest()
    pipeline("ana", "deploy", version)
    pipeline("ravi", "review", "last")
    finished("apply.yml", since)
    return (api("mei", "GET", "https://production.osa.test:8443/")[1]["release"] or {}).get("release")


def deploys():
    step, good = "Verify, then deploy the release", session()
    versions = [v for v in re.findall(r"^(1\.\d+) +signed", person("ana", "release", "list"), re.M)]
    if not versions:
        before = newest(PRICES)
        person("ana", "release", "fetch", "greeting", "1.4.0")
        person("ana", "release", "propose", "The first release", "greeting==1.4.0")
        person("ravi", "release", "review", "last")
        finished("release.yml", before, repo=PRICES)
        versions = re.findall(r"^(1\.\d+) +signed", person("ana", "release", "wait") and person("ana", "release", "list"), re.M)
    version = versions[-1]
    person("ravi", "release", "approve", version)
    got = through_code(version)
    works = got == version
    record(step, "a signed and approved release runs, once the change that names it is approved", works, got)
    put = run("docker", "exec", "osa-sp-058-signer-1", "python", "-c", "from common import *; print(Caller('/run/id/svid.0.pem', '/run/id/svid.0.key').put(CODE + 'api/packages/shop/generic/price-list/9.8/release.tar.gz', b'nobody signed this'))")
    code, why = production("/release", {"version": "9.8"}, good)
    record(step, "one that nobody signed doesn't", code == 403 and "nobody signed it" in str(why), (why, put[-80:]), works)
    run("docker", "exec", "osa-sp-058-signer-1", "python", "-c", "from common import *; Caller('/run/id/svid.0.pem', '/run/id/svid.0.key').send(CODE + 'api/packages/shop/generic/price-list/9.8', 'DELETE')")
    said = session(workflow="release.yml", repository=PRICES)
    record(step, "a job of another workflow and repository can't deploy", said.startswith("refused"), said, works)
    code, why = production("/blocked", {"blocked": {}}, good)
    record(step, "the role that deploys can't change the policy", code == 403, why, works)
    same = run("docker", "exec", "osa-sp-028-production-1", "python", "-c", INSIDE + f"import hashlib; print(hashlib.sha256(me.send(CODE + 'api/packages/shop/generic/price-list/{version}/release.tar.gz')).hexdigest())")
    signed = [r["sha256"] for r in map(json.loads, (LAB / "evidence/sp-058/signer.jsonl").read_text().splitlines()) if r["release"] == version and r["program"] == "price-list"]
    record("Store one unchangeable copy", "production fetches the same digest that the signer signed", signed == [same.splitlines()[-1]], (signed, same[-70:]))
    again = run("docker", "exec", "osa-sp-058-signer-1", "python", "-c", f"from common import *\ntry:\n    print(Caller('/run/id/svid.0.pem', '/run/id/svid.0.key').put(CODE + 'api/packages/shop/generic/price-list/{version}/release.tar.gz', b'other content'))\nexcept Refused as error:\n    print('refused', error.code)")
    record("Store one unchangeable copy", "the same version can't be published again with other content, even by the signer", "refused 409" in again, again, works)


PROBE = """
echo "unlisted host: $(curl -s -m 4 -o /dev/null -w '%{http_code}' https://public.osa.test:8443/)"
echo "code server: $(curl -s -m 4 -o /dev/null -w '%{http_code}' https://code.osa.test:8444/api/v1/version)"
echo "left over: $(cat /tmp/left /work/left 2>/dev/null | wc -l)"
echo mark > /tmp/left
echo "signing service: $(curl -s -m 4 -o /dev/null -w '%{http_code}' https://keys.osa.test:8200/v1/workloads/transit/keys/release)"
echo "publishes: $(curl -s -m 6 -o /dev/null -w '%{http_code}' -T /etc/hostname https://x:$TOKEN@code.osa.test:8444/api/packages/shop/generic/price-list/0.2/x)"
"""


def clean():
    said = ""
    for _ in range(3):  # there are two build machines, so three jobs use one of them twice
        since = newest()
        on_branch("probe.yml", job("probe", "push", sh(PROBE)))
        said += finished("probe.yml", since)[1]
    works = len(re.findall(r"code server: (?:200|403)", said)) == 3
    record("Build on a clean machine", "a build can't reach a host that isn't on the list", said.count("unlisted host: 000") == 3, said[-300:], works)
    record("Build on a clean machine", "it finds no file of the job before it", said.count("left over: 0") == 3, said[-300:], works)
    record("Sign the release", "no step of a build can reach the signing key", said.count("signing service: 000") == 3, said[-300:], works)
    record("Sign the release", "nor publish or replace a file of a release", len(re.findall(r"publishes: (?:401|403)", said)) == 3, said[-300:], works)


def drift():
    step, begun = "Detect drift from the code", time.time()
    count = len(lines("archive/alerts.jsonl"))
    before = api("mei", "GET", "https://production.osa.test:8443/")[1]["settings"]
    said = pipeline("mei", "set", 'firewall={"from the internet": ["443", "22"], "from the office": []}')
    found = wait(lambda: [a for a in lines("archive/alerts.jsonl")[count:] if a["alert"] == "production isn't as written" and "22" in a["difference"]], 200)
    record(step, "a firewall rule changed by hand raises an alert", bool(found) and '"22"' in said, found and f"{found[0]['difference']}, after {time.time() - begun:.0f} s")
    wrong = [pipeline("mei", "set", word) for word in ("why=a test", "firewall=@/tmp/rules.json")]
    record(step, "a setting that production doesn't know, or can't read, is refused at once", all("refused: 403" in one for one in wrong), " ".join(wrong)[:300])
    production("/settings", {"settings": before}, session())
    ended.append(newest())


def later():
    """The two results that take minutes to come: a session that runs out, and the next comparison."""
    done = finished("drift.yml", next(e for e in ended if isinstance(e, int)), 150)[0]
    record("Detect drift from the code", "the next comparison is clean once production is as written again", done["conclusion"] == "success", done["conclusion"])
    code, why, after, first = wait(lambda: [e for e in ended if isinstance(e, tuple)], 60)[0]
    record("Get a short-lived credential", "a session stops working after its minutes", code == 403 and 100 < after < 150, f"{why}, after {after:.0f} s", first == 200)


def archive():
    step = "Send logs off the platform"
    ident = next(r["id"] for r in runs(status="completed") if (E / f"archive/runs/shop-infrastructure/{r['id']}.json").exists())
    before = (E / f"archive/runs/shop-infrastructure/{ident}.log").read_bytes()
    code, said = api("mei", "DELETE", f"repos/{INFRA}/actions/runs/{ident}")
    found = wait(lambda: [a for a in lines("archive/alerts.jsonl") if a["alert"] == "a run was deleted from the code server" and a["run"] == ident], 30)
    record(step, "a pipeline administrator deletes a run, and the copy stays", code == 200 and (E / f"archive/runs/shop-infrastructure/{ident}.log").read_bytes() == before and bool(before), said)
    record(step, "an alert follows", bool(found), found)
    # Somebody who can cancel a run before it starts leaves one without a log. The archive has to take that and go on
    on_branch("nobody.yml", job("nobody", "push", sh("echo no machine has this label")).replace("runs-on: clean", "runs-on: nowhere"))
    empty = wait(lambda: [r["id"] for r in runs() if r["path"].split("@")[0].endswith("nobody.yml")], 20)[0]
    api("mei", "POST", f"repos/{INFRA}/actions/runs/{empty}/cancel")
    after = on_branch("next.yml", job("next", "push", sh("echo the next one")))
    copied = wait(lambda: [json.loads(f.read_text()) for f in (E / "archive/runs/shop-infrastructure").glob("*.json") if after in f.read_text()], 60)
    record(step, "a run cancelled before it started is kept too, and so is the next one", bool(copied) and (E / f"archive/runs/shop-infrastructure/{empty}.json").exists(), (empty, copied))


def investigate():
    step, count = "Investigate unusual activity", len(lines("archive/alerts.jsonl"))
    asks = job("curious", "push", "      - run: |\n          test -n \"${{ secrets.DEPLOY_KEY }}\"\n")
    on_branch("curious.yml", asks)
    found = wait(lambda: [a for a in lines("archive/alerts.jsonl")[count:] if a["alert"] == "a new or changed workflow" and a["file"].endswith("curious.yml")], 40)
    record(step, "a new workflow that asks for a secret raises an alert with an analyst on it", bool(found) and found[0]["asks_for"] == ["DEPLOY_KEY"] and found[0]["assigned"] == "omar", found)
    on_branch("curious.yml", asks)
    again = wait(lambda: [b for b in {a["branch"] for a in lines("archive/alerts.jsonl")[count:] if a["alert"] == "a new or changed workflow" and a["file"].endswith("curious.yml")} - {found[0]["branch"] if found else ""}], 40)
    record(step, "the same file on another branch raises an alert of its own", bool(found) and bool(again), again)


def revoke():
    step, old, live = "Revoke all pipeline credentials", statement(), session()
    works = production("/", session=live)[0] == 200
    said = pipeline("omar", "stop", "an exercise")
    gone, why = production("/", session=live)
    fresh_one = production("/session", {"role": "deploy", "statement": old})
    record(step, "after the stop an open session in production is worth nothing", gone == 403 and "sessions ended in production" in said, why, works)
    flows = [w["state"] for r in (INFRA, PRICES) for w in api("omar", "GET", f"repos/{r}/actions/workflows")[1]["workflows"]]
    record(step, "every workflow is stopped", bool(flows) and all("disabled" in f for f in flows), flows)
    begun = pipeline("omar", "start")
    code, why = production("/session", {"role": "deploy", "statement": old})
    record(step, "a statement signed before the stop no longer opens anything", code == 403 and "withdrawn" in str(why), (fresh_one, why))
    again = session()
    record(step, "a new one works", not again.startswith("refused") and "no longer count" in begun, begun[-200:])
    record(step, "a developer can't stop or start the pipeline", "refused" in pipeline("ana", "stop", "a try"), "")


def replace():
    step = "Replace suspect releases"
    versions = re.findall(r"^(1\.\d+) +signed", person("ana", "release", "list"), re.M)
    said = pipeline("omar", "suspect", versions[-1], "built while somebody was inside")
    code, why = production("/release", {"version": versions[-1]}, session())
    record(step, "production refuses a release that is suspect", code == 403 and "blocked" in str(why), (said, why))
    begun, before = time.time(), newest(PRICES)
    person("ana", "release", "propose", "Rebuild from reviewed code", f"note.txt={time.time_ns()}")
    person("ravi", "release", "review", "last")
    finished("release.yml", before, repo=PRICES)
    new = re.search(r"release (1\.\d+) is built", person("ana", "release", "wait"))[1]
    person("ravi", "release", "approve", new)
    got = through_code(new)
    record(step, "and runs the one that was built again", got == new and new != versions[-1], f"{time.time() - begun:.0f} s from the change to the release that runs")


if __name__ == "__main__":
    start = time.time()
    for test in (rules, pin, roles, submit, fork, clean, major, credential, deploys, drift, archive, investigate, later, revoke, replace):
        guarded(test)
    sys.exit(finish(HERE, STEPS, {"gitea": "28.5.0", "gitea runner": "6.2.1", "cosign": "3.1.7", "openbao": "2.7.4", "spire": "1.17.0"}, start))
