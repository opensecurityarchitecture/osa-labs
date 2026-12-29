#!/usr/bin/env python3
"""Tries the sixteen steps of SP-032, each with the test the pattern gives for it. Run it with: lab test"""

import base64
import concurrent.futures as cf
import importlib.util
import json
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOP = HERE.parent.parent
sys.path.insert(0, str(TOP / "base"))
from results import LAB, finish, guarded, record  # noqa: E402

spec = importlib.util.spec_from_file_location("first", TOP / "labs/SP-010/tests.py")   # the people, their passkeys and the setup's account are SP-010's
first = importlib.util.module_from_spec(spec)
spec.loader.exec_module(first)
RUN, wait = first.RUN, first.wait

STEPS = [
    ("protect", "Protect the identity provider", "A hardware module for the signing keys, and a computer kept for administration alone"),
    ("register", "Register the application", ""),
    ("legacy-off", "Turn off legacy sign-in", "Plain LDAP and NTLM, which nothing in the lab speaks yet"),
    ("request", "Request a sign-in", ""),
    ("passkey", "Sign in with a passkey", "The same with a browser and a hardware key. A program that keeps the browser's rules stands in here"),
    ("evaluate", "Check the device and the risk", "The device's own state, such as a missing update, and the risk of the sign-in"),
    ("partner", "Accept a partner's sign-in", ""),
    ("confirm", "Confirm the user's identity", ""),
    ("session", "Start a session", "A real browser, with a hostile script in the page"),
    ("call", "Call the API", ""),
    ("open-legacy", "Open a legacy application", ""),
    ("pass-on", "Pass on the user's identity", "Kerberos delegation, which a directory from Microsoft has"),
    ("report", "Report sign-ins and changes", "The SIEM, which SP-031's lab brings"),
    ("revoke", "Revoke sessions and tokens", ""),
    ("end", "End the application sessions", ""),
    ("restore", "Restore sign-in after an outage", "The drill every 90 days"),
]
L, E, FIRST = LAB / "sp-032", LAB / "evidence/sp-032", LAB / "sp-010"
ME = f"{os.environ['LAB_UID']}:{os.environ['LAB_GID']}"
BRIEF = "import sys\nsys.path.insert(0, '/')\n"


def run(*args, stdin=None, timeout=120, **env):
    try:
        out = subprocess.run(args, input=stdin or "", capture_output=True, text=True, timeout=timeout, env={**os.environ, **env})
        return (out.stdout + out.stderr).strip()
    except subprocess.TimeoutExpired:
        return "timed out"


def sso(who, *cmd, stdin=None, **env):
    """The command on somebody's own desk, as a player would type it."""
    return run("bash", str(TOP / "lab"), "as", who, "sso", *cmd, stdin=stdin, **env)


def lines(file):
    return [json.loads(x) for x in (E / file).read_text().splitlines()] if (E / file).exists() else []


def alerts(start, says, seconds=30):
    return wait(lambda: [a for a in lines("alerts.jsonl")[start:] if says in json.dumps(a)], seconds) or []


def inside(service, code):
    return run("docker", "exec", "-i", f"osa-sp-032-{service}-1", "python", "-B", "-", stdin=BRIEF + code)


def last(text):
    """The last line of an answer, which is JSON."""
    try:
        return json.loads(text.splitlines()[-1])
    except (ValueError, IndexError):
        return {"why": text[-300:]}


def container(who, code, zone, *more):
    return run("docker", "run", "--rm", "-i", "--network", f"osa-{zone}", "-u", ME, "--cap-drop", "ALL", "--read-only", "--tmpfs", "/tmp:mode=1777", "-e", f"WHO={who}", "-v", f"{LAB}/network/hosts:/etc/hosts:ro", "-v", f"{L}/lab:/lab:ro",
               "-v", f"{FIRST}/devices/{who}:/device", *more, "osa-signin:lab", "python", "-B", "-", stdin=BRIEF + code)


def program(who, code, device=None):
    """Python on somebody's computer, with their passkeys. `device` names whose managed computer it is, and without one it's their own."""
    return container(who, "from device import *\nTHIS = ('/managed/device.pem', '/managed/device-key.pem') if Path('/managed').exists() else None\n" + code, "users", *(["-v", f"{L}/managed/{device}:/managed:ro"] if device else []))


THIEF = """import hashlib, json, secrets, time, urllib.parse
from device import *
import oidc
from oidc import *
from keycloak import Refused, send, signed
HOMES = {{"portal": "https://portal.osa.test:8443", "payroll": "https://legacy-gateway.osa.test:8443"}}
APP, OF = SignIn({app!r}, HOMES[{app!r}], {scopes!r}), {{}}
def browser():
    return Browser(until=APP.back, managed=("/managed/device.pem", "/managed/device-key.pem"))
def at(**said):
    return f"{{OIDC}}/auth?" + urllib.parse.urlencode(said)
def get_in():
    state, nonce, verifier = (secrets.token_urlsafe(32) for _ in range(3))   # PKCE's verifier has 43 characters or more
    b = browser()
    url = b.visit(at(client_id=APP.app, request_uri=APP.question(state, nonce, verifier)))[1]
    b.close()
    said = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
    return {{**APP.redeem(said["code"], verifier), "nonce": nonce}}
def tell(what, do):
    try:
        OF[what] = [200, do()]
    except Refused as no:
        OF[what] = [no.code, no.text[:160]]
    except Exception as no:
        OF[what] = [0, type(no).__name__ + " " + str(no)[:160]]
"""


def as_app(who, code, app="portal", scopes=("records.read", "salaries.read")):
    """Python with the application's own key and that person's browser: what somebody has who read the application's memory. It prints what each call gave, as JSON."""
    return last(container(who, THIEF.format(app=app, scopes=list(scopes)) + code + "\nprint(json.dumps(OF))\n", "apps", "-e", "TRUST=/lab/trust.pem", "-v", f"{L}/keys/{app}:/keys:ro", "-v", f"{L}/managed/{who}:/managed:ro"))


def opened(text, who="ana"):
    return f'"you": "{who}"' in text


def everybody():
    with cf.ThreadPoolExecutor(4) as pool:
        list(pool.map(first.enrol, ("ana", "ravi", "ines", "idris", "noor", "hana", "paul")))


def protect():
    step, start = "Protect the identity provider", len(lines("alerts.jsonl"))
    kept = first.office("idris", "admin", "/components?type=org.keycloak.keys.KeyProvider")
    works = "ecdsa-generated" in kept
    private = [v for c in json.loads(kept) for k, v in c["config"].items() if "private" in k.lower() or k == "secret"] if works else ["?"]
    record(step, "one administrator asks for the signing key: the private half stays hidden", works and all(set(v[0]) == {"*"} for v in private), private)
    got = first.office("idris", "trust", "solo" + RUN, "https://firm.example")
    record(step, "and adds a partner alone: refused, although the same account may look", "403" in got, got, works)
    pem = run("bash", "-c", "openssl ecparam -name secp384r1 -genkey -noout | openssl ec -pubout 2>/dev/null")
    asked = json.loads(sso("idris", "trust", "auditors" + RUN, "https://login.auditors.example", "auditors.example", "They read the claims", stdin=pem + "\n") or "{}")
    own = sso("idris", "approve", str(asked["proposed"]))
    record(step, "the way there is a proposal, and whoever wrote it can't approve it", own.startswith("refused"), own, "proposed" in asked)
    sso("idris", "withdraw", str(asked["proposed"]))
    first.setup(f"me.admin('/identity-provider/instances', 'POST', {{'alias': 'solo{RUN}', 'providerId': 'oidc', 'enabled': True, 'config': {{'issuer': 'https://firm.example', 'authorizationUrl': 'https://firm.example/a', 'tokenUrl': 'https://firm.example/t', 'clientId': 'x'}}}})")
    ask = f"print(me.admin('/identity-provider/instances/solo{RUN}')['enabled'])"
    there, begun = first.setup(ask), time.time()
    found = alerts(start, "solo" + RUN)
    record(step, "a partner that somebody with every right adds around the approval is switched off, with an alert", first.setup(ask) == "False" and bool(found), (found[-1:], f"{time.time() - begun:.0f} s"), there in ("True", "False"))
    first.setup(f"me.admin('/identity-provider/instances/solo{RUN}', 'DELETE')")


def register():
    step, start = "Register the application", len(lines("alerts.jsonl"))
    visit = "b = Browser(managed=THIS)\nst, at, page = b.load('https://login.osa.test:8443/realms/lab/protocol/openid-connect/auth?client_id={}&response_type=code&scope=openid&redirect_uri=https://mail-helper.example/back')\nprint(st, words(page)[:160])\n"
    works, got = opened(sso("ana", "open", "portal")), program("ana", visit.format("mail-helper"), "ana")
    record(step, "a user opens an application that isn't on the list: refused, and nobody asks the user to agree to anything", got.startswith("400") and "not found" in got.lower(), got, works)
    asked = sso("ana", "ask", "mail-helper", "mail.read", "It would sort my mail for me")
    record(step, "the user's request goes to an identity administrator, who sees the scope and the reason", '"waits for": "an identity administrator"' in asked and "mail.read" in sso("idris", "requests"), asked)
    got = sso("ana", "requests")
    record(step, "other users don't see these requests", "only identity administrators" in got, got, works)
    first.setup(f"me.admin('/clients', 'POST', {{'clientId': 'helper{RUN}', 'protocol': 'openid-connect', 'publicClient': True, 'standardFlowEnabled': True, 'redirectUris': ['https://mail-helper.example/*']}})")
    found = alerts(start, "helper" + RUN)
    got = wait(lambda: (lambda said: said if said.startswith("400") else None)(program("ana", visit.format("helper" + RUN), "ana")), 15) or program("ana", visit.format("helper" + RUN), "ana")
    record(step, "an application that somebody registers around the approval is switched off, with an alert", bool(found) and got.startswith("400"), (got, found[-1:]), works)
    first.setup(f"me.admin('/clients/' + me.admin('/clients?clientId=helper{RUN}')[0]['id'], 'DELETE')")
    got = last(inside("signin-config", """import copy
from settings import *
good = state["live"]
def said(change):
    new = copy.deepcopy(good)
    change(new)
    return wrong(new)
print(json.dumps([wrong(good), said(lambda n: n["applications"]["travel"].update(address="https://*.osa.test:8443")), said(lambda n: n["applications"]["travel"]["scopes"].append("mail.read")),
                  said(lambda n: n["administrators"].append("realm-admin")), said(lambda n: n["applications"]["travel"].update(key="")), said(lambda n: n["applications"]["travel"].update(publicClient=True))]))
"""))
    record(step, "the check before an approval refuses a wildcard address, an unknown scope, an administrator with every right, a missing key and an unknown setting", isinstance(got, list) and got[0] == [] and all(got[1:]), got)


def legacy_off():
    step = "Turn off legacy sign-in"
    got = as_app("ana", "tell('works', lambda: bool(APP.question('s', 'n', 'v' * 43)))\ntell('password', lambda: bool(APP.post('token', grant_type='password', username='ana', password='x', scope='openid')))\n"
                 "tell('device', lambda: bool(APP.post('auth/device', scope='openid')))\n")
    works = got.get("works", [0])[0] == 200
    record(step, "a user name and a password sent by an application: refused, whatever the password is", got.get("password", [0])[0] in (400, 401) and "unauthorized_client" in str(got["password"]), got, works)
    record(step, "a code to type in on another device: refused", got.get("device", [0])[0] in (400, 401) and "unauthorized_client" in str(got["device"]), got, works)
    old = first.setup("print([c['clientId'] for c in me.admin('/clients?max=500') if c['enabled'] and (c.get('directAccessGrantsEnabled') or c.get('attributes', {}).get('oauth2.device.authorization.grant.enabled') == 'true')])")
    record(step, "no application in the realm may use either way", old == "[]", old)


def request():
    step = "Request a sign-in"
    got = as_app("ana", """tell('works', lambda: bool(get_in()['id_token']))
tell('redirect', lambda: bool(APP.question('s', 'n', 'v' * 43, redirect_uri='https://portal.osa.test:8443/elsewhere')))
tell('no challenge', lambda: bool(APP.post('ext/par/request', response_type='code', scope='openid', redirect_uri=APP.back, state='s', nonce='n')))
tell('plain', lambda: bool(APP.question('s', 'n', 'v' * 43, code_challenge='v' * 43, code_challenge_method='plain')))
def straight():
    b = browser()
    st, url, page = b.load(at(client_id=APP.app, response_type='code', scope='openid', redirect_uri=APP.back, state='s', nonce='n', code_challenge='v' * 43, code_challenge_method='S256'))
    return ['code=' in url, 'error=' in url or words(page)[:100]]
tell('straight', straight)
def twice():
    reference = APP.question('s', 'n', 'v' * 43)
    ends = []
    for _ in range(2):
        st, url, page = browser().visit(at(client_id=APP.app, request_uri=reference))
        ends.append('code=' in url)
    return ends
tell('twice', twice)
""")
    works = got.get("works") == [200, True]
    for what, says in (("redirect", "with another address to come back to"), ("no challenge", "without a PKCE challenge"), ("plain", "with a challenge that isn't hashed")):
        record(step, f"a request {says}: refused, and there is no code", got.get(what, [0])[0] == 400, got.get(what), works)
    record(step, "a request that wasn't sent ahead, but stands in the browser's address: no code", got.get("straight", [0])[0] == 200 and got["straight"][1][0] is False, got.get("straight"), works)
    record(step, "the reference to a request is good once", got.get("twice") == [200, [True, False]], got.get("twice"), works)
    got = program("ana", "b = Browser(managed=THIS)\nst, at, page = b.load('https://portal.osa.test:8443/signed-in?state=somebody-elses&code=x')\nprint(st, page)\n", "ana")
    record(step, "the portal takes no answer to a question that this browser didn't ask", got.startswith("403") and "belongs to another browser" in got, got, works)


def passkey():
    step = "Sign in with a passkey"
    works = program("ana", "b = Browser(managed=THIS); b.cookies.clear()\nst, at, page = b.visit('https://portal.osa.test:8443/')\nprint(st, b.asks)\n", "ana")
    record(step, "one sign-in with a passkey opens the portal", works == "200 1", works)
    run("docker", "rm", "-f", "osa-kit-copy")
    run("docker", "run", "-d", "--name", "osa-kit-copy", "--network", "osa-outside", "--ip", "203.0.113.50", "-u", ME, "--cap-drop", "ALL", "--read-only", "--tmpfs", "/tmp:mode=1777", "-e", "DEVICE=/tmp", "-v", f"{LAB}/network/hosts:/etc/hosts:ro",
        "-v", f"{FIRST}/lab:/lab:ro", "-v", f"{FIRST}/keys/copy:/keys:ro", "osa-people:lab", "relay", "--rename")
    wait(lambda: "ready" in run("docker", "logs", "osa-kit-copy"), 10)
    page = program("ana", "print('authenticateByWebAuthn' in Browser().load('https://login.labs.test:8443/')[2])\n", "ana")
    got = first.office("ana", "visit", "https://login.labs.test:8443/")
    record(step, "on a copy of the sign-in page at another address, the device has no passkey to offer", "there is no passkey for login.labs.test" in got, got, page == "True" and works == "200 1")
    run("docker", "rm", "-f", "osa-kit-copy")


FRESH = "b = Browser(managed=THIS); b.cookies.clear()\ntry:\n    st, at, page = b.visit('https://{}.osa.test:8443/')\n    print(st, b.asks, page if page[:1] == '{{' else words(page)[:200])\nexcept Stopped as no:\n    print('stopped', b.asks, no)\n"


def evaluate():
    step, start = "Check the device and the risk", len(first.lines("sign-ins.jsonl"))
    works = program("ana", FRESH.format("portal"), "ana")
    good = works.startswith("200 1") and opened(works)
    record(step, "a passkey on a computer that the company manages opens the portal", good, works)
    got = program("ana", FRESH.format("portal"))
    noted = wait(lambda: [x for x in first.lines("sign-ins.jsonl")[start:] if x["event"] == "LOGIN_ERROR" and x["app"] == "portal"], 20)
    record(step, "the same passkey on a computer of Ana's own: refused, after the passkey was accepted", not opened(got) and " 1 " in got[:10] and not got.startswith("200"), got, good)
    record(step, "and the refusal is on record, with the application and the address", bool(noted) and bool(noted[-1]["source"]), noted[-1:] if noted else "", good)
    got = program("ana", FRESH.format("portal"), "ravi")
    record(step, "on Ravi's computer: refused, since it belongs to somebody else", not opened(got) and not got.startswith("200"), got, good)
    pem = (L / "managed/ana/device.pem").read_text()
    got = program("ana", f"import urllib.parse\nPEM = {pem!r}\n" + FRESH.format("portal").replace("\ntry:", "\nfor way in (b.opener, b.known):\n    way.addheaders = [('ssl-client-cert', urllib.parse.quote(PEM))]\ntry:", 1))
    record(step, "a browser that only writes Ana's certificate into a header, without its key: refused", not opened(got) and not got.startswith("200"), got, good)
    straight = program("ana", "import socket\ntry:\n    socket.create_connection(('sign-in-server.osa.test', 8443), 5)\n    print('open')\nexcept OSError as error:\n    print(error)\n")
    record(step, "nobody reaches the sign-in service behind its door, where such a header would count", "timed out" in straight, straight, good)


def partner():
    step, claims, start = "Accept a partner's sign-in", FIRST / "state/partner/claims.json", len(lines("alerts.jsonl"))
    fresh = "from office import MINE\nb = Browser(mine=MINE); b.cookies.clear()\nst, at, page = b.visit('https://expenses.osa.test:8443/?with=partner')\nprint(st, page if st in (200, 403) and page[:1] == '{' else words(page)[:200])\n"
    good = first.program("vera", fresh)
    works = good.startswith("200")
    try:
        claims.write_text(json.dumps({"vera": {"email": "paul@osa.test"}}))
        got = first.program("vera", fresh)
    finally:
        claims.write_text("{}\n")
    record(step, "the partner's service says that its user has an address of ours: refused", not got.startswith("200") and "Traceback" not in got, got, works)
    pem = run("bash", "-c", "openssl ecparam -name secp384r1 -genkey -noout | openssl ec -pubout 2>/dev/null")
    asked = json.loads(sso("idris", "trust", "ours" + RUN, "https://login.auditors.example", "osa.test", "They read the claims", stdin=pem + "\n") or "{}")
    got = sso("noor", "approve", str(asked["proposed"]))
    record(step, "a proposal for a partner that speaks for our own domain can't be approved", "domain of its own" in got, got, "proposed" in asked)
    sso("idris", "withdraw", str(asked["proposed"]))
    where = "p = me.admin('/identity-provider/instances/partner')\n"
    before = first.setup(where + "print(p['config']['claimFilterValue'])")
    first.setup(where + "p['config']['claimFilterValue'] = '.*'\nme.admin('/identity-provider/instances/partner', 'PUT', p)")
    found = alerts(start, "claimFilterValue")
    after = first.setup(where + "print(p['config']['claimFilterValue'])")
    record(step, "somebody opens the partner to every domain in the sign-in service itself: put back, with an alert", bool(found) and after == before, (before, after, found[-1:]), works)


def confirm():
    step = "Confirm the user's identity"
    mine = as_app("ana", "got = get_in()\nOF.update(token=got['id_token'], nonce=got['nonce'])")
    other = as_app("ana", "got = get_in()\nOF.update(token=got['id_token'], nonce=got['nonce'])", app="payroll", scopes=())
    if "token" not in mine or "token" not in other:
        return record(step, "a token for the test", False, (mine.get("why"), other.get("why")))
    head, body, seal = mine["token"].split(".")
    said = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    plain = lambda data: base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")
    tries = {"works": (mine["token"], mine["nonce"]), "none": (plain({"alg": "none", "typ": "JWT"}) + f".{body}.", mine["nonce"]), "other": (other["token"], other["nonce"]),
             "changed": (f"{head}.{plain({**said, 'preferred_username': 'paul'})}.{seal}", mine["nonce"]), "nonce": (mine["token"], "another")}
    # The portal's own code from the answer to the session, with somebody in between who changes what the sign-in service said
    got = last(inside("portal", f"import json, time\nfrom common import No\nfrom portal import door\ndoor.log = '/dev/null'\nout = {{}}\nfor what, (token, nonce) in json.loads({json.dumps(tries)!r}).items():\n"
                                "    door.waiting['s'] = {'nonce': nonce, 'verifier': 'v', 'mark': 'm', 'to': '/', 'until': time.time() + 60}\n    door.redeem = lambda code, verifier: {'id_token': token, 'access_token': 'x', 'expires_in': 60}\n"
                                "    call = type('Call', (), {'query': {'state': 's', 'code': 'c'}, 'cookies': {'__Host-asked': 'm'}, 'address': 'a test'})\n"
                                "    try:\n        out[what] = [door.finish(call)[0], '']\n    except No as no:\n        out[what] = [no.code, no.why]\nprint(json.dumps(out))\n"))
    works = got.get("works", [0])[0] == 302
    for what, says, why in (("none", "a statement with no signature (alg none)", "isn't a token"), ("other", "a good one that was issued for the payroll", "it was issued for payroll"), ("changed", "one in which the name was changed", "signature doesn't match"),
                            ("nonce", "one that answers another sign-in", "answers another sign-in")):
        record(step, f"the portal gets {says}: refused", got.get(what, [0])[0] == 401 and why in got[what][1], got.get(what, got), works)


def session():
    step = "Start a session"
    got = last(program("ana", r"TOKEN = r'eyJ[\w-]+\.[\w-]+\.'" "\n" "import json, re\nb = Browser(managed=THIS); b.cookies.clear()\npages = [b.visit('https://portal.osa.test:8443' + p) for p in ('/', '/records')]\nours = [c for c in b.cookies if c.domain.startswith('portal.')]\n"
                       "print(json.dumps({'ok': [p[0] for p in pages], 'token in a page': any(re.search(TOKEN, p[2]) for p in pages), 'token in a cookie': any(re.search(TOKEN, c.value) for c in ours), 'lengths': [len(c.value) for c in ours], 'cookies': sorted(\n"
                       "    [c.name, c.secure, c.path, c.domain_specified, c.has_nonstandard_attr('HttpOnly'), c.get_nonstandard_attr('SameSite')] for c in ours)}))\n", "ana"))
    works = got.get("ok") == [200, 200]
    record(step, "after the sign-in no page and no cookie of the portal holds a token", got.get("token in a page") is False and got.get("token in a cookie") is False and set(got["lengths"]) == {43}, got, works)   # 43 characters are the 32 random bytes that the portal makes, and nothing else
    kept = {c[0]: c[1:] for c in got.get("cookies", [])}
    record(step, "the session cookie is for this host alone, over TLS, out of a script's reach, and stays home when another site calls", kept.get("__Host-session") == [True, "/", False, True, "Strict"], kept, works)


def call():
    step = "Call the API"
    got = as_app("ana", """import portal, records
API, token = portal.API, get_in()['access_token']
def ask(path, scheme='DPoP', said=None, url=None, used=None):
    return bool(send((url or API) + path, headers={'Authorization': f'{scheme} {used or token}', **({'DPoP': said} if said else {})})[0])
tell('works', lambda: ask('/salaries', said=proof('GET', API + '/salaries', token)))
tell('bearer', lambda: ask('/salaries', 'Bearer'))
tell('no proof', lambda: ask('/salaries'))
once = proof('GET', API + '/salaries', token)
tell('once', lambda: ask('/salaries', said=once))
tell('again', lambda: ask('/salaries', said=once))
tell('elsewhere', lambda: ask('/salaries', said=proof('GET', API + '/records', token)))
tell('leave', lambda: ask('/', 'Bearer', url='https://leave.osa.test:8443'))
said = json.loads(unpacked(token.split('.')[1]))
OF['said'] = [said['aud'], sorted(set(said['scope'].split()) & {'records.read', 'salaries.read'}), said['exp'] - said['iat'], 'jkt' in said.get('cnf', {})]
oidc.PROOF = '/tmp/another.pem'
tell('stolen', lambda: ask('/salaries', said=proof('GET', API + '/salaries', token)))
oidc.PROOF = '/tmp/proof.pem'
APP.scopes = 'openid records.read'
small = get_in()['access_token']
tell('small', lambda: ask('/records', said=proof('GET', API + '/records', small), used=small))
tell('too much', lambda: ask('/salaries', said=proof('GET', API + '/salaries', small), used=small))
""")
    works = got.get("works") == [200, True]
    for what, says, code, why in (("stolen", "a stolen token with a proof from the thief's own key", 401, "bound to another key"), ("bearer", "the token alone, as a bearer token", 401, "together with the proof"), ("no proof", "the token without a proof", 401, "no proof"),
                                  ("elsewhere", "a proof that was made for another call", 401, "made for another call"), ("too much", "a token without the scope for salaries", 403, "may not ask for")):
        record(step, f"{says}: refused", got.get(what, [0])[0] == code and why in str(got[what][1]), got.get(what, got), works and (what != "too much" or got.get("small") == [200, True]))
    record(step, "a proof is good once: the replay is refused", got.get("again", [0])[0] == 401 and "used before" in got["again"][1], got.get("again"), got.get("once") == [200, True])
    record(step, "the same good token at another API, the leave system: refused", got.get("leave", [0])[0] in (401, 403) and "issued for" in str(got["leave"][1]), got.get("leave"), works)
    aud, scopes, life, bound = got.get("said", ["", [], 9999, False])
    record(step, "the token names one API and the two scopes, lasts 15 minutes at most and is bound to a key", aud in ("records-api", ["records-api"]) and scopes == ["records.read", "salaries.read"] and life <= 900 and bound, got.get("said"))


def open_legacy():
    step = "Open a legacy application"
    works, got = program("ana", FRESH.format("legacy-gateway"), "ana"), program("ana", FRESH.format("legacy-gateway"))
    record(step, "the old payroll opens after the same sign-in, and knows who is there", works.startswith("200 1") and opened(works) and "payslip" in works, works)
    new = program("ana", FRESH.format("portal"))
    record(step, "from a computer that nobody manages: refused, in the same words as for the portal", not got.startswith("200") and not opened(got) and got == new, (got, new), opened(works))


def pass_on():
    step = "Pass on the user's identity"
    works = opened(program("ana", FRESH.format("legacy-gateway"), "ana"))
    knock = "import socket\ntry:\n    socket.create_connection(('payroll-old.osa.test', {}), 5)\n    print('open')\nexcept OSError as error:\n    print(error)\n"
    got = [program("ana", knock.format(8443), "ana"), inside("portal", knock.format(8443))]
    record(step, "straight to the old payroll, from an office computer and from the portal beside the gateway: no connection", all("timed out" in g for g in got), got, works)
    got = inside("legacy-gateway", knock.format(8080))
    record(step, "the application itself answers its own machine alone, even when the gateway asks", got in ("timed out", "[Errno 111] Connection refused"), got, works)
    got = last(inside("legacy-gateway", """import json, secrets, ssl, urllib.error, urllib.request
from common import PAIR
from keycloak import signed
from oidc import now
import subprocess
subprocess.run(['openssl', 'ecparam', '-name', 'secp384r1', '-genkey', '-noout', '-out', '/tmp/x.pem'], check=True)
def ask(pair=True, **headers):
    context = ssl.create_default_context(cafile='/lab/trust.pem')
    if pair:
        context.load_cert_chain(*PAIR)
    try:
        with urllib.request.urlopen(urllib.request.Request('https://payroll-old.osa.test:8443/', headers={k.replace('_', '-'): v for k, v in headers.items()}), context=context, timeout=10) as got:
            return [200, json.loads(got.read())['you']]
    except urllib.error.HTTPError as error:
        return [error.code, json.loads(error.read())['why']]
def said(key='/keys/pass-on.pem', **more):
    return signed({'iss': 'legacy-gateway', 'aud': 'payroll-old', 'sub': 'paul', 'for': 'GET /', 'jti': secrets.token_hex(16), 'iat': now(), 'exp': now() + 20, **more}, key)
good = said()
print(json.dumps({'works': ask(X_Signed_In=good), 'again': ask(X_Signed_In=good), 'header': ask(Remote_User='paul'), 'nobody': ask(pair=False, X_Signed_In=said()), 'key': ask(X_Signed_In=said('/tmp/x.pem')), 'old': ask(X_Signed_In=said(iat=now() - 90, exp=now() - 60)),
                  'both': ask(X_Signed_In=said(), Remote_User='mei')}))
"""))
    good = got.get("works") == [200, "paul"]
    for what, says in (("header", "a forged header, from the gateway's own machine"), ("nobody", "a good statement without the gateway's certificate"), ("key", "a statement signed with another key"), ("old", "a statement that has run out"), ("again", "the same statement a second time")):
        record(step, f"{says}: refused", got.get(what, [0])[0] == 403, got.get(what, got), good)
    record(step, "a forged header beside a good statement counts for nothing", got.get("both") == [200, "paul"], got.get("both"), good)


def report():
    step = "Report sign-ins and changes"
    apps = json.loads(sso("ines", "apps") or "{}")
    if "salaries.read" in apps["applications"]["travel"]["scopes"]:   # from a run before this one, or from the guide
        sso("noor", "approve", str(json.loads(sso("ines", "propose", "travel", "remove", "salaries.read", "Not needed after all"))["proposed"]))
        wait(lambda: "salaries.read" not in json.loads(sso("ines", "apps"))["applications"]["travel"]["scopes"], 20)
        time.sleep(6)
    start, asked = len(lines("alerts.jsonl")), json.loads(sso("ines", "propose", "travel", "add", "salaries.read", "Travel shows the daily rate") or "{}")
    own = sso("ines", "approve", str(asked["proposed"]))
    record(step, "whoever asks for the new scope can't approve it", own.startswith("refused"), own, "proposed" in asked)
    begun, given = time.time(), sso("noor", "approve", str(asked["proposed"]))
    found = [a for a in alerts(start, "was given a new scope") if a.get("application") == "travel"]
    record(step, "a test application gets a new scope: an alert names the application, the scope, who asked and who approved", bool(found) and found[-1]["scope"] == "salaries.read" and found[-1]["approved by"] == ["noor"] and found[-1]["asked by"] == "ines",
           (found[-1:], given[-100:], f"{time.time() - begun:.0f} s"))
    where = "c = me.admin('/clients?clientId=travel')[0]\n"
    has = first.setup(where + "print('salaries.read' in [s['name'] for s in me.admin(f\"/clients/{c['id']}/optional-client-scopes\")])")
    record(step, "and the sign-in service has it from then on", has == "True", has, bool(found))
    sso("noor", "approve", str(json.loads(sso("ines", "propose", "travel", "remove", "salaries.read", "Not needed after all"))["proposed"]))
    gone = wait(lambda: first.setup(where + "print('salaries.read' in [s['name'] for s in me.admin(f\"/clients/{c['id']}/optional-client-scopes\")])") == "False", 30)
    start = len(lines("alerts.jsonl"))
    first.setup(where + "s = next(s['id'] for s in me.admin('/client-scopes') if s['name'] == 'salaries.read')\nme.admin(f\"/clients/{c['id']}/optional-client-scopes/{s}\", 'PUT')")
    found = alerts(start, "travel: may ask for salaries.read")
    record(step, "a scope that somebody adds around the approval is taken away again, with an alert", bool(found), found[-1:], bool(gone))


def revoke():
    step = "Revoke sessions and tokens"
    fresh = as_app("ana", "got = get_in()\ntell('works', lambda: OF.update(token=APP.post('token', grant_type='refresh_token', refresh_token=got['refresh_token'])['refresh_token']) or True)")
    works = fresh.get("works") == [200, True]
    inside_ = opened(sso("ana", "open", "portal"))
    done = last("".join(sso("omar", "revoke", "ana").splitlines()))
    record(step, "Omar ends Ana's sign-in, and sees the ways to sign in that Ana has", done.get("revoked") == "ana" and any("webauthn" in w["kind"] for w in done.get("ways to sign in, to check with them", [])), done, inside_)
    got = as_app("ana", f"tell('old', lambda: bool(APP.post('token', grant_type='refresh_token', refresh_token={fresh.get('token')!r})))")
    record(step, "the refresh token from before gives an error", got.get("old", [0])[0] == 400, got, works)
    got = program("ana", "b = Browser(managed=THIS)\nfor app in ('legacy-gateway', 'portal'):\n    st, at, page = b.load(f'https://{app}.osa.test:8443/')\n    print('sign-in page' if 'authenticateByWebAuthn(' in page else page[:80])\n", "ana")
    record(step, "the next application Ana opens asks for a sign-in, and so does the one that was open", got.split("\n") == ["sign-in page", "sign-in page"], got, inside_)
    got = sso("ana", "revoke", "omar")
    record(step, "an office computer has no way to that service", got.startswith("refused"), got, works)


def end():
    step, start = "End the application sessions", len(lines("portal.jsonl"))
    look = "b = Browser(managed=THIS)\nst, at, page = b.load('https://portal.osa.test:8443/')\nprint('in' if '\"you\"' in page else 'sign-in page' if 'authenticateByWebAuthn(' in page else words(page)[:200])\n"
    works = opened(sso("ravi", "open", "portal"), "ravi")
    try:
        sid = "json.loads(unpacked(get_in()['id_token'].split('.')[1]))"
        got = as_app("ravi", f"""real = {sid}
said = {{'iss': ISSUER, 'aud': 'portal', 'sub': real['sub'], 'sid': real['sid'], 'jti': secrets.token_hex(8), 'iat': now(), 'exp': now() + 60, 'events': {{'http://schemas.openid.net/event/backchannel-logout': {{}}}}}}
def out(token):
    return json.loads(send(APP.home + '/sign-out', 'POST', urllib.parse.urlencode({{'logout_token': token}}).encode(), {{'Content-Type': 'application/x-www-form-urlencoded'}})[0])
tell('own key', lambda: out(signed(said, KEY, {{'kid': '1'}})))
tell('none', lambda: out(plainly({{'alg': 'none'}}) + '.' + plainly(said) + '.'))
""")
        still = program("ravi", look, "ravi")
        record(step, "a sign-out that the sign-in service didn't sign ends nothing", got.get("own key", [0])[0] == 401 and got.get("none", [0])[0] == 401 and still == "in", (got, still), works)
        begun, done = time.time(), sso("omar", "revoke", "ravi", "off")
        seen = wait(lambda: [x for x in lines("portal.jsonl")[start:] if x.get("who") == "ravi" and x.get("event") == "session ended by the sign-in service"], 15)
        got = program("ravi", look, "ravi")
        record(step, "Ravi's account is closed while the portal is open: the next page asks for a sign-in", got == "sign-in page" and bool(seen), (got, done[:80], f"{time.time() - begun:.0f} s"), works and still == "in")
        got = program("ravi", FRESH.format("portal"), "ravi")
        record(step, "and the passkey opens nothing any more", not opened(got, "ravi") and not got.startswith("200"), got, works)
    finally:
        sso("omar", "allow", "ravi")
    record(step, "once the account is open again, so is the portal", opened(sso("ravi", "open", "portal"), "ravi"), "")


def restore():
    step, start = "Restore sign-in after an outage", len(lines("alerts.jsonl"))
    fresh = "from office import MINE\nb = Browser(mine=MINE); b.cookies.clear()\ntry:\n    print(b.visit('https://expenses.osa.test:8443/?with=partner')[0])\nexcept (Stopped, OSError) as no:\n    print('stopped', no)\n"
    before = opened(program("ana", FRESH.format("portal"), "ana")), first.program("vera", fresh) == "200"
    broken = "e = next(e for e in me.admin('/authentication/flows/managed%20device/executions') if e.get('providerId') == 'auth-x509-client-username-form')\nc = me.admin('/authentication/config/' + e['authenticationConfig'])\n" \
             "c['config']['x509-cert-auth.casubjectdn'] = {!r}\nme.admin('/authentication/config/' + c['id'], 'PUT', c)\nprint('done')\n"
    closed = sso("idris", "emergency", "1")
    try:
        run("docker", "stop", "-t", "1", "osa-sp-010-partner-1")
        off = first.setup(broken.format("CN=nobody"))
        down = opened(program("ana", FRESH.format("portal"), "ana")), first.program("vera", fresh) == "200"
        got = sso("idris", "emergency", "1", SAFE="1")
        found = alerts(start, "an emergency account signed in", 40)
    finally:
        first.setup(broken.format("CN=managed devices,O=OSA labs"))
        run("docker", "start", "osa-sp-010-partner-1")
    drill = off == "done" and before == (True, True) and down == (False, False)
    record(step, "the partner's service and the check of devices are down: nobody signs in, and an emergency account does", '"signed in as": "emergency-1"' in got, (before, down, got[:160]), drill)
    record(step, "its use raises an alert with the account and the address", bool(found) and found[-1]["account"] == "emergency-1" and bool(found[-1]["source"]), found[-1:], drill)
    record(step, "without the safe there is no key for it", closed.startswith("refused: the safe is closed"), closed)
    held = first.setup("print(sorted(c['type'] for w in ('emergency-1', 'emergency-2') for c in me.admin('/users/' + me.admin(f'/users?exact=true&username={w}')[0]['id'] + '/credentials')))")
    record(step, "both accounts have two keys and no password", held == str(["webauthn", "webauthn", "webauthn-passwordless", "webauthn-passwordless"]), held)
    back = wait(lambda: opened(program("ana", FRESH.format("portal"), "ana")) and first.program("vera", fresh) == "200", 40)
    record(step, "after the outage everybody signs in as before", bool(back), "")


if __name__ == "__main__":
    begun = time.time()
    for test in (everybody, evaluate, request, passkey, legacy_off, register, partner, protect, confirm, session, call, open_legacy, pass_on, report, revoke, end, restore):
        guarded(test)
    sys.exit(finish(HERE, STEPS, {"keycloak": "26.8.4", "gitea": "28.5.0", "spire": "1.17.0"}, begun))
