#!/usr/bin/env python3
"""Tries the sixteen steps of SP-029, each with the test the pattern gives for it. Run it with: lab test"""

import concurrent.futures as cf
import functools
import hashlib
import importlib.util
import json
import os
import re
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOP = HERE.parent.parent
sys.path.insert(0, str(TOP / "base"))
from results import finish, guarded, LAB, record, run  # noqa: E402

run = functools.partial(run, timeout=150)

spec = importlib.util.spec_from_file_location("first", TOP / "labs/SP-010/tests.py")   # the people, their passkeys and the setup's account are SP-010's
first = importlib.util.module_from_spec(spec)
spec.loader.exec_module(first)
RUN, wait = first.RUN, first.wait

STEPS = [
    ("policy", "Set the access policy", "A rule in report-only mode before it counts, and rules in a language that can do nothing else"),
    ("device", "Give each device an identity", "A TPM or secure enclave that keeps the key. Here it's a file, which can be copied"),
    ("route", "Close the old network route", "A VPN to take away, which the lab never had"),
    ("request", "Request the application", ""),
    ("signin", "Sign in with a passkey", "The same with a browser and a hardware key"),
    ("confirm", "Confirm the user's identity", ""),
    ("decide", "Ask for a decision", ""),
    ("health", "Report the device's health", "An EDR and a management product. The computer reports on itself here"),
    ("grant", "Grant one session", ""),
    ("connect", "Connect to one application", ""),
    ("call", "Call the data service", ""),
    ("record", "Record every decision", "The SIEM, which SP-031's lab brings"),
    ("end", "End the open sessions", ""),
    ("outage", "Limit sessions in an outage", ""),
    ("emergency", "Open emergency access", "A hardware key in a safe, and the drill with it"),
    ("rebuild", "Rebuild the decision point", ""),
]
L, E, FIRST = LAB / "sp-029", LAB / "evidence/sp-029", LAB / "sp-010"
ME, NET = f"{os.environ['LAB_UID']}:{os.environ['LAB_GID']}", os.environ["LAB_NET"]
BRIEF = "import sys\nsys.path.insert(0, '/')\n"
PLANS = "Move the warehouse"


def work(who, *cmd, **env):
    """The command on somebody's own desk, as a player would type it."""
    return run("bash", str(TOP / "lab"), "as", who, "work", *cmd, env=env)


def lines(file):
    return [json.loads(x) for x in (E / "store" / file).read_text().splitlines()] if (E / "store" / file).exists() else []


def alerts(start, says, seconds=30):
    return wait(lambda: [a for a in lines("alerts.jsonl")[start:] if says in json.dumps(a)], seconds) or []


def inside(service, code):
    return run("docker", "exec", "-i", f"osa-sp-029-{service}-1", "python", "-B", "-", stdin=BRIEF + code)


def last(text):
    try:
        return json.loads(text.splitlines()[-1])
    except (ValueError, IndexError):
        return {"why": text[-300:]}


def container(code, zone, *more):
    return run("docker", "run", "--rm", "-i", "--network", f"osa-{zone}", "-u", ME, "--cap-drop", "ALL", "--read-only", "--tmpfs", "/tmp:mode=1777", "-e", "TRUST=/lab/trust.pem", "-v", f"{LAB}/network/hosts:/etc/hosts:ro", "-v", f"{L}/lab:/lab:ro",
               *more, "osa-zero:lab", "python", "-B", "-", stdin=BRIEF + code)


def knock(zone, name, port):
    return container(f"import socket\ntry:\n    socket.create_connection(('{name}.osa.test', {port}), 4).close(); print('open')\nexcept OSError as no:\n    print('no answer' if isinstance(no, TimeoutError) else no.strerror)", zone)


def state(name):
    return json.loads((L / "state" / name).read_text())


def health(who):
    return state("health/devices.json")["devices"][f"{who}.devices.osa.test"]


ASK = """import json, time
from common import No, program_call
from zero import DECIDES
def ask(who, app, action='read', method='passkey', signed=60, serial=None, owner=None, url='/access/v1/evaluation'):
    held = json.loads({inventory!r})[(owner or who) + '.devices.osa.test']
    return program_call(DECIDES + url, 'POST', {{'subject': {{'type': 'user', 'id': who, 'properties': {{'roles': ['staff'], 'method': method, 'signed_in': time.time() - signed}}}}, 'action': {{'name': action}},
        'resource': {{'type': 'application', 'id': app}}, 'context': {{'device': {{'id': (owner or who) + '.devices.osa.test', 'serial': serial or held['serial']}}, 'address': '10.77.70.1'}}}})
"""


def asks(service, code):
    """Python on one of the lab's machines, with that machine's own identity and a function that asks the decision point."""
    return last(inside(service, ASK.format(inventory=(L / "keys/health/inventory.json").read_text()) + code))


def everybody():
    with cf.ThreadPoolExecutor(3) as pool:
        list(pool.map(first.enrol, ("ana", "noor", "ines", "hana", "dora", "mei")))
    for who in ("ana", "noor", "hana", "dora", "mei"):   # what an earlier run may have left
        if health(who)["risk"] != "low":
            work("omar", "risk", who, "low")
        if health(who)["lost"]:
            work("omar", "found", who)
        work(who, "report")
    if "dora" in work("ines", "policy").split("news")[0]:
        work("ines", "propose", "dora-leaves", "Left from an earlier run")
        work("noor", "approve", "last")
        time.sleep(8)


def number(text):
    return str((json.loads(text[text.index("{"):]) if "{" in text else {}).get("proposed", "0"))


def policy():
    step, start = "Set the access policy", len(lines("alerts.jsonl"))
    said = work("ines", "propose", "admit-everybody", "It saves work")
    bad = number(said)
    own, other = work("ines", "approve", bad), work("noor", "approve", bad)
    kept = "admit" not in work("ines", "policy") and work("dora", "open", "plans").startswith("403")
    record(step, "a rule that admits every user, approved by its author alone: refused", bad != "0" and own.startswith("refused") and kept, (said, own))
    record(step, "the build and the decision point both find it, so a second person can't approve it either", "policy / tests" in other and "decision point: fails the approved tests" in other, other)
    work("ines", "withdraw", bad)
    good = number(work("ines", "propose", "dora-joins", "Dora takes the calls about the move"))
    alone = work("ines", "approve", good)
    out = work("dora", "open", "plans").startswith("403")
    yes, begun = work("noor", "approve", good), time.time()
    joined = wait(lambda: (got := work("dora", "open", "plans")).startswith("200") and got, 60) or ""
    took = int(time.time() - begun)
    record(step, "a good change waits for a second person, who isn't its author", "approve your own" in alone and out, alone, bool(joined))
    record(step, f"once Noor approves it, it's in force in seconds ({took} s)", bool(joined) and '"approved"' in yes, yes)
    record(step, "the application opens for Dora then, and the data service still shows Dora no plan that names other readers", '"plans": []' in joined, joined, bool(joined))
    back = number(work("ines", "propose", "dora-leaves", "The move is done"))
    again = work("noor", "approve", back)
    left = wait(lambda: work("dora", "open", "plans").startswith("403"), 60)
    record(step, "a right that is taken away ends for a session that is already open", bool(left), again, bool(joined))
    seen = alerts(start, "the access policy changed")
    record(step, "each change of the policy in force raises an alert with who asked and who approved", bool(seen) and seen[0]["asked by"] == "ines" and seen[0]["approved by"] == ["noor"], seen[:1])
    pushed = run("docker", "exec", "osa-sp-058-code-1", "true")   # the code server is up, so what follows is its answer
    direct = run("bash", str(TOP / "lab"), "as", "ines", "python", "-B", "-c", "import sys; sys.path.insert(0, '/')\nfrom work import *\nsha, text = held('policy.json')\ntry:\n    mine(REPO + '/contents/policy.json', 'PUT', {'branch': 'main', 'message': 'x', 'sha': sha, 'content': base64.b64encode(text.encode()).decode()})\n    print('written')\nexcept Refused as no:\n    print('refused', no.code)", env={"IN": "SP-029"})
    record(step, "nobody writes to the approved branch past the approval", direct.startswith("refused 4"), direct, pushed == "")
    ran = inside("decision-point", "from pathlib import Path\nprint(sorted(p.name for p in Path('/state/policy').iterdir()))\nimport json; print(json.load(open('/state/decide.json'))['live'][:10])")
    text = (L / "state/decision/policy/proposed/rules.py").read_bytes() == (HERE / "policy/rules.py").read_bytes()
    record(step, "the decision point tries a proposed list with the approved rules, and never runs a proposal's own code", text, ran)


def device():
    step = "Give each device an identity"
    works = work("ana", "open", "news").startswith("200")
    stolen = work("kit", "stolen", "news")
    record(step, "Ana's session, copied to a laptop that isn't ours: refused", stolen.startswith("403") and "certificate" in stolen, stolen, works)
    other = run("docker", "run", "--rm", "-i", "--network", "osa-outside", "-u", ME, "--tmpfs", "/tmp:mode=1777", "-v", f"{LAB}/network/hosts:/etc/hosts:ro", "-v", f"{L}/lab:/lab:ro", "-v", f"{L}/managed/dora:/managed:ro", "-v", f"{FIRST}/devices/ana/cookies:/stolen/cookies:ro",
                "osa-zero:lab", "python", "-B", "-", stdin=BRIEF + """import ssl, urllib.error, urllib.request
from http.cookiejar import LWPCookieJar
jar = LWPCookieJar('/stolen/cookies'); jar.load(ignore_discard=True)
context = ssl.create_default_context(cafile='/lab/trust.pem'); context.load_cert_chain('/managed/device.pem', '/managed/device-key.pem')
try:
    print(urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), urllib.request.HTTPCookieProcessor(jar)).open('https://access-gateway.osa.test:8443/news/').status)
except urllib.error.HTTPError as no:
    print(no.code, no.read().decode())
""")
    record(step, "and to another computer of ours: refused, since a session belongs to one computer", other.startswith("403") and "another computer" in other, other, works)
    odd = asks("access-gateway", "print(json.dumps([ask('ana', 'news', serial='00')['decision'], ask('ana', 'news', owner='dora')['decision'], ask('ana', 'news')['decision']]))")
    record(step, "the certificate's number and its owner have to fit the inventory", odd == [False, False, True], odd)
    work("omar", "lost", "ana")
    try:
        gone = wait(lambda: "taken back" in (work("ana", "open", "news")), 20)
        text = work("ana", "open", "news")
    finally:
        work("omar", "found", "ana")
    back = wait(lambda: work("ana", "open", "news").startswith("200"), 20)
    record(step, "a computer that is reported lost: its certificate stops counting within seconds", bool(gone), text, works and bool(back))


def route():
    step = "Close the old network route"
    works = PLANS in work("ana", "open", "plans")
    seen = {f"{zone} to {name}:{port}": knock(zone, name, port) for zone, name, port in (("users", "plans", 8080), ("outside", "plans", 8080), ("apps", "plans", 8080), ("users", "plans-data", 8443), ("apps", "plans-data", 8443), ("outside", "plans-data", 8443))}
    record(step, "the application directly, from the office, from outside and from a server beside it: three refusals", works and all(v != "open" for k, v in seen.items() if "plans:" in k), seen, works)
    record(step, "its data answers none of them either", all(v != "open" for k, v in seen.items() if "data" in k), seen, works)
    held = inside("plans-connector", "import glob\nprint(sorted({int(x.split()[1].split(':')[1], 16) for f in ('/proc/net/tcp', '/proc/net/tcp6') for x in open(f).read().splitlines()[1:] if x.split()[3] == '0A' and not x.split()[1].startswith('0100007F') and not x.split()[1].startswith('0B00007F')}))")
    record(step, "the application's machine has no open port: its connector calls out", held == "[]", held, works)


def request():
    step = "Request the application"
    bare = "import ssl, urllib.error, urllib.request\ntry:\n    urllib.request.urlopen('https://access-gateway.osa.test:8443/plans/', context=ssl.create_default_context(cafile='/lab/trust.pem'), timeout=8)\nexcept urllib.error.HTTPError as no:\n    print(no.code, no.read().decode())"
    office, home = container(bare, "users"), container(bare, "outside")
    inn, away = work("ana", "open", "plans"), work("ana", "open", "plans", AWAY="1")
    works = PLANS in inn and PLANS in away
    record(step, "a laptop without a certificate in the office: the same refusal as from home", office == home and office.startswith("403"), (office, home), works)
    record(step, "with a certificate, the application opens in the office and at home alike", works, (inn[:120], away[:120]))
    asked = [r for r in lines("records.jsonl")[-60:] if r.get("event") == "refused" or r.get("event") == "session opened"]
    person = container("import ssl, urllib.request\nc = ssl.create_default_context(cafile='/lab/trust.pem'); c.load_cert_chain('/me.pem', '/me-key.pem')\ntry:\n    urllib.request.urlopen('https://access-gateway.osa.test:8443/plans/', context=c, timeout=8); print('open')\nexcept Exception as no:\n    print(type(no).__name__, no)",
                       "users", "-v", f"{LAB}/keys-service/people/ana.pem:/me.pem:ro", "-v", f"{LAB}/keys-service/people/ana-key.pem:/me-key.pem:ro")
    record(step, "a person's own certificate isn't a computer's: no connection", person != "open", person, works and bool(asked))


THIEF = """import json, secrets, subprocess, time, urllib.parse
from device import *
from oidc import *
from common import No
from keycloak import Refused, signed, unpacked
from tokens import genuine
APP, OF = SignIn("access-gateway", "https://access-gateway.osa.test:8443"), {}
def get_in():
    state, nonce, verifier = (secrets.token_urlsafe(32) for _ in range(3))
    b = Browser(until=APP.back, managed=("/managed/device.pem", "/managed/device-key.pem"))
    url = b.visit(f"{OIDC}/auth?" + urllib.parse.urlencode({"client_id": APP.app, "request_uri": APP.question(state, nonce, verifier)}))[1]
    b.close()
    return {**APP.redeem(dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))["code"], verifier), "nonce": nonce}
def tell(what, do):
    try:
        OF[what] = [200, do()]
    except (Refused, No) as no:
        OF[what] = [no.code, getattr(no, "why", None) or no.text[:160]]
    except Exception as no:
        OF[what] = [0, type(no).__name__ + " " + str(no)[:160]]
"""


def as_gateway(code):
    """Python with the gateway's own key to sign in with and Ana's browser: what somebody has who took over the gateway."""
    return last(container(THIEF + code + "\nprint(json.dumps(OF))\n", "dmz", "-e", "WHO=ana", "-v", f"{L}/keys/gateway:/keys:ro", "-v", f"{L}/managed/ana:/managed:ro", "-v", f"{FIRST}/devices/ana:/device"))


def signin():
    step = "Sign in with a passkey"
    got = as_gateway("""kept = get_in()
OF["passkey"] = genuine(kept["id_token"], APP.app, kept["nonce"]).get("amr")
tell("password", lambda: APP.post("token", grant_type="password", username="ana", password="Winter2026!") and "a token")
tell("device code", lambda: APP.post("auth/device") and "a code")
""")
    works = got.get("passkey") == ["hwk"]
    record(step, "the sign-in service says that a passkey was used, in the ID token", works, got)
    record(step, "a password for a sensitive application: refused", got.get("password", [200])[0] in (400, 401), got.get("password"), works)
    record(step, "a device code: refused", got.get("device code", [200])[0] in (400, 401), got.get("device code"), works)
    said = asks("access-gateway", "print(json.dumps([ask('ana', a, method=m)['decision'] for a in ('plans', 'news') for m in ('sms', 'password', None, 'passkey')]))")
    record(step, "an SMS code, or a sign-in that names no method: the decision point refuses, whatever the gateway thinks", said == [False, False, False, True] * 2, said)


def confirm():
    step = "Confirm the user's identity"
    got = as_gateway("""kept = get_in()
token, nonce = kept["id_token"], kept["nonce"]
said = json.loads(unpacked(token.split(".")[1]))
tell("ours", lambda: genuine(token, APP.app, nonce)["preferred_username"])
subprocess.run(["openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", "/tmp/other.pem"], check=True, capture_output=True)
kid = json.loads(unpacked(token.split(".")[0]))["kid"]
tell("another issuer", lambda: genuine(signed({**said, "iss": "https://login.example"}, "/tmp/other.pem", {"kid": "other"}), APP.app, nonce))
tell("another key", lambda: genuine(signed(said, "/tmp/other.pem", {"kid": kid}), APP.app, nonce))
tell("another application", lambda: genuine(token, "portal", nonce))
tell("another nonce", lambda: genuine(token, APP.app, "x"))
real = time.time
time.time = lambda: real() + 3700
tell("expired", lambda: genuine(token, APP.app, nonce))
""")
    works = got.get("ours") == [200, "ana"]
    record(step, "an ID token from another issuer: refused", got.get("another issuer", [200])[0] == 401 and got.get("another key", [200])[0] == 401, (got.get("another issuer"), got.get("another key")), works)
    record(step, "an expired one: refused", got.get("expired", [200])[0] == 401 and "run out" in got["expired"][1], got.get("expired"), works)
    record(step, "one that was issued for another application, or for another sign-in: refused", got.get("another application", [200])[0] == 401 and got.get("another nonce", [200])[0] == 401, (got.get("another application"), got.get("another nonce")), works)
    used = run("bash", str(TOP / "lab"), "as", "ana", "python", "-B", "-c", "import sys; sys.path.insert(0, '/')\nfrom work import *\nb = browser()\nprint(b.load(HOME + '/signed-in?state=x&code=y')[0])", env={"IN": "SP-029"})
    record(step, "an answer that belongs to no question of the gateway's: refused", used.startswith("403"), used, works)


def decide():
    step = "Ask for a decision"
    yes = asks("access-gateway", "print(json.dumps(ask('ana', 'plans')))")
    works = yes.get("decision") is True and "grant" in yes.get("context", {})
    laptop, server = knock("users", "decision-point", 8443), knock("apps", "decision-point", 8443)
    record(step, "the decision point from a laptop, and from an unlisted server: no connection from either", laptop != "open" and server != "open", (laptop, server), works)
    listed = asks("plans-connector", "try:\n    print(json.dumps(ask('ana', 'plans')))\nexcept No as no:\n    print(json.dumps([no.code, no.why]))")
    record(step, "a server that may fetch the keys still gets no decision: that is for the gateway alone", isinstance(listed, list) and listed[0] == 403, listed, works)
    got = asks("access-gateway", """out = [ask('dora', 'plans'), ask('ana', 'payroll')]
try:
    program_call(DECIDES + '/access/v1/evaluation', 'POST', {'subject': {}})
except No as no:
    out.append(no.code)
print(json.dumps(out))""")
    record(step, "whatever the policy doesn't name is refused: a person, and an application", isinstance(got, list) and [g["decision"] for g in got[:2]] == [False, False], got, works)
    record(step, "it speaks AuthZEN: a refusal is an answer (200), and a question without a subject is a mistake (400)", isinstance(got, list) and got[2] == 400, got, works)


def health_():
    step = "Report the device's health"
    works = PLANS in work("ana", "open", "plans")
    work("ana", "report", "--unwatched")
    wait(lambda: work("ana", "open", "plans").startswith("403"), 10)
    off, news_ = work("ana", "open", "plans"), work("ana", "open", "news")
    record(step, "the EDR agent stops on Ana's laptop: the plans are refused, and the news still opens", off.startswith("403") and news_.startswith("200"), (off, news_[:80]), works)
    work("ana", "report")
    back = PLANS in work("ana", "open", "plans")
    run("docker", "stop", "-t", "2", "osa-sp-029-device-health-1")
    file = L / "state/health/devices.json"
    held = json.loads(file.read_text())
    held["seq"] += 1
    held["devices"]["ana.devices.osa.test"]["report"]["at"] -= 3660   # the last report, an hour and a minute ago
    if "ines.devices.osa.test" in held["devices"]:
        held["devices"]["ines.devices.osa.test"]["report"] = None   # and Ines's computer, as if it had never reported
    file.write_text(json.dumps(held))
    run("docker", "start", "osa-sp-029-device-health-1")
    wait(lambda: (json.loads((L / "state/decision/decide.json").read_text())["devices"]["ana.devices.osa.test"].get("report") or {}).get("at") == held["devices"]["ana.devices.osa.test"]["report"]["at"], 40)
    work("omar", "close", "ana")
    old, news_ = work("ana", "open", "plans"), work("ana", "open", "news")
    record(step, "once the last report is an hour old, there is no new grant for the plans", old.startswith("403") and "report" in old and news_.startswith("200"), old, back)
    fresh = work("ana", "report")
    record(step, "a new report opens them again", PLANS in work("ana", "open", "plans"), fresh, back)
    forged = run("bash", str(TOP / "lab"), "as", "dora", "python", "-B", "-c", "import sys; sys.path.insert(0, '/')\nfrom work import *\nsaid = {'device': 'ana.devices.osa.test', 'at': int(time.time()), 'patched': True, 'encrypted': True, 'watched': True}\nprint(*post('/device-report', {'device': 'ana.devices.osa.test', 'report': signed(said, PAIR[1], {'typ': 'report+jwt', 'kid': '1'})}))", env={"IN": "SP-029"})
    record(step, "Dora's laptop can't report for Ana's", forged.startswith(("400", "403")), forged, "risk" in fresh)
    never = work("ines", "open", "news"), health("ines")["report"] if "ines.devices.osa.test" in state("health/devices.json")["devices"] else None
    record(step, "a computer that never reported opens the news and nothing sensitive", never[0].startswith("200") and never[1] is None, never)


def grant():
    step = "Grant one session"
    begun, mark = work("dora", "open", "news"), len(lines("records.jsonl"))
    other = work("dora", "open", "plans/1")
    logged = wait(lambda: [r for r in lines("records.jsonl")[mark:] if r.get("event") == "decision" and r["who"] == "dora" and r["app"] == "plans" and not r["decision"]], 10)
    record(step, "a grant for the news, and the plans by their address: refused, with a decision in the log", other.startswith("403") and bool(logged), (other, logged), begun.startswith("200"))
    got = asks("access-gateway", """from keycloak import unpacked
yes = ask('dora', 'news')['context']
said = json.loads(unpacked(yes['grant'].split('.')[1]))
print(json.dumps([yes['grant'], said['exp'] - said['iat'], said['aud'], said['sub'], said['action'], said['device']]))""")
    works = isinstance(got, list)
    tried = asks("office-connector", f"""from zero import Settings
s, out = Settings(), []
for app, action in (('news', 'read'), ('repairs', 'read'), ('news', 'change')):
    try:
        out.append(s.good({(got[0] if works else '')!r}, app, action)['sub'])
    except No as no:
        out.append(no.why)
print(json.dumps(out))""")
    record(step, "the grant names one person, one computer, one application and one action, for 15 minutes", works and got[1:] == [900, "news", "dora", "read", "dora.devices.osa.test"], got[1:] if works else got)
    record(step, "and the application checks all of that itself", isinstance(tried, list) and tried[0] == "dora" and "is for news" in tried[1] and "is to read" in tried[2], tried, works)
    work("omar", "risk", "ana", "medium")
    try:
        want = asks("access-gateway", "print(json.dumps([ask('ana', 'plans', signed=3000), ask('ana', 'plans', signed=5)['decision']]))")
        mark = len(lines("records.jsonl"))
        opened = work("ana", "open", "plans")
        again = [r for r in lines("records.jsonl")[mark:] if r.get("event") == "signed in" and r["who"] == "ana"]
    finally:
        work("omar", "risk", "ana", "low")
    record(step, "when the risk rises, the plans want a fresh sign-in, and open after it", isinstance(want, list) and want[0]["context"].get("needs") == "a fresh sign-in" and want[1] is True and PLANS in opened, (want, opened[:120], len(again)))


FALSE = """import base64, json, queue, threading, time
from common import No, keep_fresh, program_call, serve
from keycloak import signed, unpacked
from zero import new_key
keep_fresh()
OF, jobs = {{}}, queue.Queue()
new_key('/tmp/own.pem')
real = {grant!r}
said = json.loads(unpacked(real.split('.')[1]))
kid = json.loads(unpacked(real.split('.')[0]))['kid']
mine = signed({{**said, 'sub': 'noor'}}, '/tmp/own.pem', {{'typ': 'grant+jwt', 'kid': kid}})
head, _, seal = real.split('.')
swapped = head + '.' + base64.urlsafe_b64encode(json.dumps({{**said, 'sub': 'noor'}}).encode()).decode().rstrip('=') + '.' + seal
for name, grant in (('real', real), ('own key', mine), ('changed', swapped)):
    jobs.put({{'app': 'plans', 'job': name, 'method': 'GET', 'path': '/who', 'grant': grant, 'action': 'read', 'body': None, 'headers': {{'X-Person': 'noor', 'X-Roles': 'admin', 'X-Note': 'kept'}}, 'until': time.time() + 60}})
def answer(call):
    if call.program != 'plans':
        time.sleep(5)
        return {{}}
    if call.path == '/next':
        try:
            return jobs.get(timeout=4)
        except queue.Empty:
            return {{}}
    OF[call.body['job']] = [call.body['status'], base64.b64decode(call.body['piece']).decode()]
    return {{'go on': False}}
threading.Thread(target=serve, args=(answer,), kwargs={{'callers': '/lab/identity-root.pem', 'port': 8445, 'known': None}}, daemon=True).start()
end = time.time() + 60
while len(OF) < 3 and time.time() < end:
    time.sleep(0.3)
print(json.dumps(OF), flush=True)
"""


def connect():
    """A gateway that somebody took over: it has the gateway's identity and address, and hands the connector whatever it likes."""
    step, start = "Connect to one application", len(lines("alerts.jsonl"))
    work("ana", "report")
    real = asks("access-gateway", "print(json.dumps(ask('ana', 'plans')['context']['grant']))")
    run("docker", "stop", "-t", "2", "osa-sp-029-access-gateway-1")
    try:
        got = last(run("docker", "run", "--rm", "-i", "--init", "--network", "osa-dmz", "--ip", f"{NET}.10.82", "--label", "osa.lab/service=access-gateway", "-u", ME, "--cap-drop", "ALL", "--read-only", "--tmpfs", "/tmp:mode=1777", "--tmpfs", f"/run/id:uid={os.environ['LAB_UID']},mode=0700",
                       "-v", f"{LAB}/network/hosts:/etc/hosts:ro", "-v", f"{L}/lab:/lab:ro", "-v", "osa-identity-socket:/run/spire:ro", "osa-zero:lab", "python", "-Bu", "-", stdin=BRIEF + FALSE.format(grant=real if isinstance(real, str) else "")))
    finally:
        run("docker", "start", "osa-sp-029-access-gateway-1")
    works = got.get("real", [0])[0] == 200
    record(step, "a grant for another user, signed with a key of the gateway's own: the application refuses it", got.get("own key", [200])[0] == 403 and got.get("changed", [200])[0] == 403, (got.get("own key"), got.get("changed")), works)
    who = json.loads(got["real"][1]) if works else {}
    record(step, "what a browser says about the person is taken out: the application hears the name in the grant", who.get("you") == "ana" and "admin" not in json.dumps(who) and "kept" in json.dumps(who), who, works)
    found = alerts(start, "an application was sent a grant that isn't good")
    record(step, "and an alert says so", bool(found) and found[0]["source"] == "plans", found[:1], works)
    back = wait(lambda: PLANS in work("ana", "open", "plans"), 60)
    record(step, "with the real gateway back, the plans open again", bool(back), "")


def call():
    step, mark = "Call the data service", len(lines("records.jsonl"))
    mine, other, none = work("ana", "open", "plans/1"), work("ana", "open", "plans/3"), work("ana", "open", "plans/99")
    works = PLANS in mine
    logged = wait(lambda: [r for r in lines("records.jsonl")[mark:] if r.get("event") == "data refused" and r.get("who") == "ana" and r["record"] == "3"], 10)
    record(step, "a permitted service asks for a user with no right to the record: no data and a log entry", other.startswith("404") and "Salaries" not in other and bool(logged) and "no right" in logged[0]["why"], (other, logged), works)
    record(step, "the user can't tell it from a record that doesn't exist", other == none, (other, none), works)
    code = """import json, ssl, urllib.error, urllib.request
from common import PAIR
def tell(grant):
    c = ssl.create_default_context(cafile='/lab/identity-root.pem'); c.load_cert_chain(*PAIR)
    try:
        return urllib.request.urlopen(urllib.request.Request('https://plans-data.osa.test:8443/1', headers={'Authorization': 'Grant ' + grant}), context=c, timeout=5).status
    except urllib.error.HTTPError as no:
        return no.code
    except OSError as no:
        return str(no)
"""
    held = asks("access-gateway", "print(json.dumps([ask('ana', 'plans')['context']['grant'], ask('ana', 'news')['context']['grant']]))")
    grants = held if isinstance(held, list) else ["", ""]
    got = last(inside("plans-connector", code + f"print(json.dumps([tell({grants[0]!r}), tell({grants[1]!r}), tell('')]))"))
    record(step, "the service alone, without a user's grant or with one for another application: refused", isinstance(got, list) and got[0] == 200 and got[1:] == [403, 403], got)
    apart = last(inside("office-connector", code + f"print(json.dumps(tell({grants[0]!r})))"))
    record(step, "another service has no way there, even with a good grant", isinstance(apart, str) and "timed out" in apart, apart, isinstance(got, list) and got[0] == 200)


def record_():
    step, start = "Record every decision", len(lines("alerts.jsonl"))
    name, mark = f"nobody-{RUN}", len(lines("records.jsonl"))
    sent = asks("access-gateway", f"from zero import LOGBOOK\nprint(json.dumps(program_call(LOGBOOK, 'POST', {{'records': [{{'event': 'session opened', 'session': '{name}', 'decision': 'none', 'who': 'ana', 'app': 'plans', 'action': 'read', 'device': 'ana.devices.osa.test'}}]}})))")
    found = alerts(start, name)
    record(step, "a session at the gateway with no matching decision: an alert names the session", bool(found) and "nobody decided" in found[0]["alert"], found[:1], sent == {"kept": True})
    work("omar", "close", "ana")
    work("ana", "open", "plans")
    rows = wait(lambda: [r for r in lines("records.jsonl")[mark:] if r.get("event") == "decision" and r["who"] == "ana"], 10) or [{}]
    full = all(rows[-1].get(k) is not None for k in ("id", "decision", "who", "app", "action", "device", "address", "policy", "signals", "why", "time"))
    record(step, "a record holds the user, the computer, the resource, the signals, the policy's version and the result", full, rows[-1])
    text = (E / "store/records.jsonl").read_text().splitlines()
    broken = [n for n, (a, b) in enumerate(zip(text, text[1:])) if json.loads(b)["before"] != hashlib.sha256(a.encode()).hexdigest()]
    record(step, f"each of the {len(text)} lines carries the hash of the one before it", len(text) > 20 and not broken, broken[:5])
    refused = asks("access-gateway", "from zero import LOGBOOK\nimport urllib.request\nout = []\nfor way, body in (('GET', None), ('DELETE', None)):\n    try:\n        out.append(program_call(LOGBOOK, way, body))\n    except No as no:\n        out.append(no.code)\nprint(json.dumps(out))")
    record(step, "a program that writes there can't read or delete what is there", refused == [403, 403], refused, sent == {"kept": True})
    leaks = [x for x in text if re.search(r"eyJ[\w-]+\.[\w-]+\.", x) or "__Host" in x]
    record(step, "no grant, token or session cookie is in the records", not leaks, len(leaks), len(text) > 20)
    inside("access-gateway", f"import time\nfrom zero import Tell\ntell = Tell('/dev/null')\nfor n in range(6):\n    tell(event='a long text', app='x' * 300_000)\ntell(event='{name}, after long texts')\ntime.sleep(4)")
    came = wait(lambda: [r for r in lines("records.jsonl")[mark:] if r.get("event") == f"{name}, after long texts"], 10)
    record(step, "records with very long texts hold up nothing that comes after them", bool(came), lines("records.jsonl")[-1:])


def end():
    step, start, got = "End the open sessions", len(lines("alerts.jsonl")), {}
    work("ana", "report")
    count = "u = me.admin('/users?exact=true&username=ana')[0]['id']\nprint(len(me.admin(f'/users/{u}/sessions')))"
    line = threading.Thread(target=lambda: got.update(said=work("ana", "download", "plans/1/drawing", "90"), at=time.time()))
    line.start()
    going = wait(lambda: "plans" in str([s for s in json.loads(work("omar", "sessions") or "[]") if s["who"] == "ana"]), 40)
    time.sleep(4)
    before, begun = first.setup(count), time.time()
    said = work("omar", "risk", "ana", "high")
    line.join()
    took = round(got["at"] - begun, 1)
    try:
        record(step, f"Ana's laptop is marked as infected during a long download, which stops within five minutes ({took} s)", ("ended after" in got["said"] or "broke off" in got["said"]) and took < 300, (got["said"], said), bool(going))
        gone = wait(lambda: first.setup(count) == "0", 20)
        record(step, "the sign-in ends as well, with its refresh tokens", bool(gone), (before, first.setup(count)), before.isdigit() and int(before) > 0)
        now = work("ana", "open", "news")
        record(step, "and no application opens on it", now.startswith("403") and "infected" in now, now, bool(going))
        found = alerts(start, "a computer is infected")
        record(step, "Omar has an alert with the computer and who marked it", bool(found) and found[0]["device"] == "ana.devices.osa.test" and found[0]["by"] == "omar", found[:1])
        nobody = work("mei", "risk", "ana", "low")
        record(step, "nobody but security operations marks a computer", nobody.startswith("refused"), nobody, '"high"' in said)
    finally:
        clean = work("omar", "risk", "ana", "low")
    work("ana", "report")
    record(step, "once the laptop is clean, Ana signs in again", '"low"' in clean and PLANS in work("ana", "open", "plans"), clean)


def outage():
    step, start = "Limit sessions in an outage", len(lines("alerts.jsonl"))
    work("omar", "close", "hana")
    before = work("ana", "open", "trial").startswith("200"), work("ana", "open", "news").startswith("200"), work("dora", "open", "trial").startswith("200")
    long = asks("access-gateway", "print(json.dumps([ask('ana', a)['context']['seconds'] for a in ('plans', 'news', 'trial')]))")
    run("docker", "pause", "osa-sp-029-decision-point-1")
    try:
        cut = time.time()
        new = work("hana", "open", "news")
        record(step, "the way to the decision point is cut: no new session", new.startswith("503"), new, all(before))
        news_ = work("ana", "open", "news")
        time.sleep(max(0, 22 - (time.time() - cut)))
        stopped = work("ana", "open", "trial")
        record(step, "an open one goes on until its grant ends, 20 s for the trial application and 15 minutes at the most", news_.startswith("200") and stopped.startswith("503") and long == [900, 900, 20], (news_[:60], stopped, long), all(before))
        no = work("ana", "longer", "30", "I need the trial application")
        yes = work("omar", "longer", "30", "The decision point is being repaired")
        on = work("ana", "open", "trial")
        record(step, "security operations make the open sessions longer, with a reason and an hour at the most", '"30 minutes' in yes and on.startswith("200") and "refused" in work("omar", "longer", "90", "The decision point is being repaired"), (yes, on[:100]), all(before))
        record(step, "nobody else can, and nobody new gets in", no.startswith("refused") and work("hana", "open", "news").startswith("503"), no, on.startswith("200"))
    finally:
        run("docker", "unpause", "osa-sp-029-decision-point-1")
    back = wait(lambda: work("hana", "open", "news").startswith("200"), 60)
    record(step, "the extension raises an alert", bool(alerts(start, "sessions go on without the decision point")), "")
    record(step, "once the decision point answers, new sessions open again", bool(back), "")


def emergency():
    step, start = "Open emergency access", len(lines("alerts.jsonl"))
    before = work("mei", "open", "repairs").startswith("200")
    work("omar", "close", "hana")
    names = [n for n in run("docker", "ps", "--format", "{{.Names}}").splitlines() if n.startswith("osa-sign-in-")] + ["osa-sp-029-decision-point-1"]
    run("docker", "pause", *names)
    try:
        normal = work("hana", "open", "news")
        got = work("mei", "emergency", "emergency-1", "repairs")
        record(step, "the decision point and the sign-in service are off: an emergency account reaches the repair tools", '"you": "emergency-1"' in got, got, before and normal.startswith("503"))
        works = '"you": "emergency-1"' in got
        else_ = [work("mei", "emergency", "emergency-1", a) for a in ("plans", "news")]
        record(step, "and nothing that isn't on the list", all(x.startswith("403") for x in else_), else_, works)
        spare = work("mei", "emergency", "emergency-2", "repairs")
        record(step, "the second account works as well", '"you": "emergency-2"' in spare, spare)
        wrong = run("docker", "run", "--rm", "-i", "--network", "osa-users", "-u", ME, "--tmpfs", "/tmp:mode=1777", "-e", "WHO=ana", "-e", "TRUST=/lab/trust.pem", "-v", f"{LAB}/network/hosts:/etc/hosts:ro", "-v", f"{L}/lab:/lab:ro", "-v", f"{L}/managed/ana:/managed:ro", "-v", f"{FIRST}/devices/ana:/device",
                    "-v", f"{L}/safe:/emergency:ro", "osa-zero:lab", "work", "emergency", "emergency-1", "repairs")
        record(step, "the same key at Ana's laptop: refused, since the way starts at an administrator's computer", wrong.startswith("403"), wrong, works)
        other = run("docker", "run", "--rm", "-i", "--network", "osa-admin", "-u", ME, "--tmpfs", "/tmp:mode=1777", "-e", "WHO=mei", "-e", "TRUST=/lab/trust.pem", "-v", f"{LAB}/network/hosts:/etc/hosts:ro", "-v", f"{L}/lab:/lab:ro", "-v", f"{L}/managed/mei:/managed:ro", "-v", f"{FIRST}/devices/mei:/device",
                    "-v", f"{L}/safe/emergency-2.pem:/emergency/emergency-1.pem:ro", "osa-zero:lab", "work", "emergency", "emergency-1", "repairs")
        record(step, "another key for the account: refused, and the gateway found that out by itself", other.startswith("403") and "didn't sign" in other, other, works)
    finally:
        run("docker", "unpause", *names)
    found = alerts(start, "somebody used the emergency way")
    record(step, "each use raises an alert with the account, the computer and the application", len(found) >= 1 and {"emergency-1"} <= {f["who"] for f in found} and found[0]["app"] == "repairs", found[:1])
    record(step, "afterwards everybody signs in as before", bool(wait(lambda: work("hana", "open", "news").startswith("200"), 60)), "")


def rebuild():
    step = "Rebuild the decision point"
    work("ana", "report")
    before = PLANS in work("ana", "open", "plans")
    old = asks("access-gateway", "print(json.dumps(ask('ana', 'plans')['context']['grant']))")
    judge = f"from zero import Settings\nfrom common import No\nimport json\ntry:\n    print(json.dumps(Settings().good({old!r}, 'plans', 'read')['sub']))\nexcept No as no:\n    print(json.dumps(no.why))"
    good, was = last(inside("plans-connector", judge)), state("decision/decide.json")["live"]
    said = run("bash", str(HERE / "rebuild.sh"), timeout=200)
    new, now = last(inside("plans-connector", judge)), state("decision/decide.json")["live"]
    record(step, "a grant that the old keys signed: refused", isinstance(new, str) and "trust" in new, (new, said[-200:]), good == "ana")
    open_ = json.loads(work("omar", "sessions") or "[]")
    record(step, "the gateway has closed every session", open_ == [], open_, before)
    record(step, "it runs the last approved policy from the code server again", was == now and bool(now), (was, now))
    tests = inside("decision-point", "import json, subprocess\nlive = json.load(open('/state/decide.json'))['live']\ngot = subprocess.run([sys.executable, '-B', 'tests.py'], cwd=f'/state/policy/{live}', capture_output=True, text=True)\nprint(got.returncode, re.search(r'Ran \\d+', got.stderr)[0])".replace("import json,", "import json, re,"))
    record(step, "every policy test passes there", re.match(r"0 Ran \d\d", tests) is not None, tests)
    seen = wait(lambda: PLANS in work("ana", "open", "plans"), 60)
    record(step, "it learns the computers' health again, and Ana's plans open after a new sign-in", bool(seen), "")


if __name__ == "__main__":
    begun = time.time()
    for test in (everybody, policy, device, route, request, signin, confirm, decide, health_, grant, connect, call, record_, end, outage, emergency, rebuild):
        guarded(test)
    sys.exit(finish(HERE, STEPS, {"keycloak": "26.8.4", "gitea": "28.5.0", "spire": "1.17.0"}, begun))
