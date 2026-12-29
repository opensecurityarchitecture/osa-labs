#!/usr/bin/env python3
"""Tries the sixteen steps of SP-030, each with the test the pattern gives for it. Run it with: lab test"""

import concurrent.futures as cf
import importlib.util
import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOP = HERE.parent.parent
sys.path.insert(0, str(TOP / "base"))
from results import LAB, finish, guarded, record  # noqa: E402

spec = importlib.util.spec_from_file_location("modern", TOP / "labs/SP-032/tests.py")   # the people, their passkeys and the applications' sign-in come from the labs below
modern = importlib.util.module_from_spec(spec)
spec.loader.exec_module(modern)
first, run, wait, last, ME = modern.first, modern.run, modern.wait, modern.last, modern.ME

STEPS = [
    ("rules", "Define and test access rules", ""),
    ("register", "Register the API", ""),
    ("harden", "Harden and patch the gateway", "A critical fix that is in within hours, and a list of the websites that a browser may call from"),
    ("approve", "Approve each client", "An agreement with each client's owner"),
    ("token", "Get a short-lived token", "A real phone, whose security chip keeps the key"),
    ("gate", "Check the token and the limits", ""),
    ("forward", "Forward accepted requests", ""),
    ("authorise", "Check each operation and record", ""),
    ("cap", "Limit each business function", "A second factor above the limit"),
    ("query", "Read only the fields needed", ""),
    ("outbound", "Restrict outbound calls", ""),
    ("external", "Call an external API", ""),
    ("answer", "Return the permitted fields", ""),
    ("report", "Report unusual calls", "The SIEM, which SP-031's lab brings"),
    ("retire", "Retire the old version", "A name server that has forgotten the old name, which SP-016's lab brings"),
    ("revoke", "Revoke the stolen token", ""),
]
L, E, FIRST = LAB / "sp-030", LAB / "evidence/sp-030", LAB / "sp-010"
CONTRACT = json.loads((HERE / "apis/openapi.json").read_text())
BRIEF = "import sys\nsys.path.insert(0, '/')\n"

# Python on a phone. `tell` makes a call and keeps what came back, and it waits when the app has used up its calls for the minute
CALLS = BRIEF + """import time
from api import *
OF = {}
def head(method, path, token, **more):
    return {"Authorization": "DPoP " + token, "DPoP": oidc.proof(method, HOME + path.split("?")[0], token), **more}
def tell(what, method, path, body=None, token=None, headers=None, **more):
    token = token or T
    for _ in range(3):
        code, text, got = go(method, path, body if body is None or isinstance(body, str) else json.dumps(body), headers if headers is not None else head(method, path, token, **more))
        if code != 429 or "Too many calls" not in text:
            break
        time.sleep(int(got.get("Retry-After") or 2) + 1)
    OF[what] = [code, text, dict(got.items())]
    return code
def web(name, home, *scopes):   # the token that a web application holds for whoever sits at this managed computer
    ours, verifier = oidc.SignIn(name, home, scopes), "v" * 50
    b = Browser(until=ours.back, managed=("/managed/device.pem", "/managed/device-key.pem"))
    url = b.visit(f"{oidc.OIDC}/auth?" + urllib.parse.urlencode({"client_id": name, "request_uri": ours.question("s" * 20, "n" * 20, verifier)}))[1]
    b.close()
    return ours.redeem(dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))["code"], verifier)["access_token"]
"""
PHONE = CALLS + "app()\nT = signed_in()\n"


def lines(file):
    return [json.loads(x) for x in (E / file).read_text().splitlines()] if (E / file).exists() else []


def alerts(start, says, seconds=30):
    return wait(lambda: [a for a in lines("alerts.jsonl")[start:] if says in json.dumps(a)], seconds) or []


def api(who, *cmd):
    """The command on somebody's own desk, as a player would type it."""
    return run("bash", str(TOP / "lab"), "as", who, "api", *cmd, timeout=300)


def inside(service, code):
    return run("docker", "exec", "-i", f"osa-sp-030-{service}-1", "python", "-B", "-", stdin=BRIEF + code)


def box(code, zone, *more, start=BRIEF):
    return run("docker", "run", "--rm", "-i", "--network", f"osa-{zone}", "-u", ME, "--cap-drop", "ALL", "--read-only", "--tmpfs", "/tmp:mode=1777", "-v", f"{LAB}/network/hosts:/etc/hosts:ro", "-v", f"{L}/lab:/lab:ro", *more,
               "osa-api:lab", "python", "-B", "-", stdin=start + code)


def phone(who, code):
    """What each call gave, by its name: the status, the text and the headers."""
    return last(box(code + "\nprint(json.dumps(OF))\n", "outside", "-e", f"WHO={who}", "-v", f"{FIRST}/devices/{who}:/device", "-v", f"{FIRST}/phones/{who}:/phone:ro", start=PHONE))


def program(code):
    """The warehouse's system. T is its token."""
    return last(box("import time\nT = warehouse()\n" + code + "\nprint(json.dumps(OF))\n", "outside", "-e", "WHO=tom", "-v", f"{L}/keys/warehouse:/warehouse:ro", start=CALLS))


def desk(who, app, home, scopes, keys, code):
    """Somebody at a web application, on a computer that the company manages."""
    return last(box(f"T = web({app!r}, {home!r}, *{scopes!r})\n{code}\nprint(json.dumps(OF))\n", "users", "-e", f"WHO={who}", "-v", f"{FIRST}/devices/{who}:/device", "-v", f"{keys[0]}:/managed:ro", "-v", f"{keys[1]}:/keys:ro", start=CALLS))


def sql(text):
    return run("docker", "exec", "osa-sp-030-api-db-1", "psql", "-U", "postgres", "-At", "orders", "-c", text)


def status(got, name):
    return got.get(name, [0, str(got)])[0]


def text(got, name):
    return got.get(name, [0, str(got)])[1]


def why(got, name):
    """What the gateway wrote down for a call. The caller never sees it."""
    ident = json.loads(got[name][1]).get("instance", "")[-36:] if name in got and got[name][1].startswith("{") else "none"
    return next((c["why"] for c in reversed(wait(lambda: [c for c in lines("calls/calls.jsonl") if c["txn"] == ident], 5) or []) if c["txn"] == ident), "nothing in the record")


def everybody():
    """Everyone's keys first. The two customers make theirs on their phones, from outside."""
    for who in ("lea", "milo"):
        (FIRST / "devices" / who / "shop-app/tokens").unlink(missing_ok=True)   # the last run took back every token of this app, and a phone may still hold one
        if not list((FIRST / "devices" / who).glob("*.json")):
            wait(lambda who=who: first.code_of(who))
            got = box("import api\nprint(api.main('enrol'))\n", "outside", "-e", f"WHO={who}", "-v", f"{FIRST}/devices/{who}:/device", "-v", f"{FIRST}/phones/{who}:/phone:ro")
            if "your passkey is on this phone" not in got:
                raise RuntimeError(f"{who} got no passkey: {got[-300:]}")
    first.enrol("dora")
    first.enrol("ana")
    sql("DELETE FROM used")


def rules():
    step, day = "Define and test access rules", CONTRACT["paths"]["/orders"]["post"]["x-rule"]["day"]
    built = {}
    for idea, says in (("one-line-less", "somebody else's order"), ("quick-refunds", "a customer may refund"), ("for-everybody", "no sign-in")):
        asked = last_json(api("ana", "propose", idea, "It makes things easier"))
        number = str(asked.get("proposed", ""))
        built[idea] = last_json(api("ravi", "checks", number))
        got = api("ravi", "approve", number)
        there = isinstance(asked.get("proposed"), int)
        ok = there and got.startswith("refused") and built[idea].get("contract / refusals (pull_request)", "").startswith("failure")
        record(step, {"one-line-less": "a change that drops the owner's check from an order: the build tries it and fails, so nobody can approve it", "quick-refunds": "a change that lets customers give themselves a refund: the build says no",
                      "for-everybody": "a change that opens an operation to callers without a token: the build says no, and so does the register"}[idea], ok and (idea != "for-everybody" or built[idea].get("register", "").startswith("failure")), (built[idea], got), there)
        api("ana", "withdraw", number)
    now = json.loads(inside("api-config", "from config import *\nprint(json.dumps(state['live']['paths']['/orders']['post']['x-rule']['day']))"))
    idea, new = ("more-in-december", 30) if now == day else ("back-to-twenty", 20)
    number = str(last_json(api("ana", "propose", idea, "People buy presents")).get("proposed"))
    alone = api("ana", "approve", number)
    done = last_json(api("ravi", "approve", number))
    record(step, "a sound change passes both, and the one who asked can't approve it", alone.startswith("refused") and done.get("asked by") == "ana", (alone, done), "approved" in done)
    begun = time.time()
    live = wait(lambda: json.loads((L / "kept/openapi.json").read_text())["paths"]["/orders"]["post"]["x-rule"]["day"] == new and json.loads((L / "state/service/contract.json").read_text())["paths"]["/orders"]["post"]["x-rule"]["day"] == new, 40)
    record(step, "a second person approves it, and the gateway and the service have the new contract within seconds", live, f"{time.time() - begun:.0f} s", "approved" in done)


def last_json(text):
    try:
        return json.loads(text[text.index("{"):text.rindex("}") + 1])
    except ValueError:
        return {"why": text[-300:]}


def register():
    step, start = "Register the API", len(lines("alerts.jsonl"))
    got = last_json(api("ines", "routes"))
    names = {o["operationId"] for p in CONTRACT["paths"].values() for m, o in p.items() if m != "parameters"}
    record(step, "every operation at the gateway is in the register, with an owner, its callers and an end date", got.get("owner") == "ines" and bool(got.get("ends")) and set(got.get("operations", {})) == names
           and got["at the gateway and not in the register"] == got["in the register and not at the gateway"] == [], got)
    says = "from config import *\nimport copy\ngood = state['live']\nout = [wrong(good)]\nfor k, v in (('owner', None), ('callers', []), ('retires', '2020-01-01')):\n    bad = copy.deepcopy(good)\n    bad['x-api'][k] = v\n    out.append(wrong(bad))\nprint(json.dumps(out))\n"
    got = json.loads(inside("api-config", says))
    record(step, "a contract without an owner, without callers or past its end date doesn't go live", got[0] == [] and "the register needs owner" in got[1] and "the register needs callers" in got[2] and any("retirement" in w for w in got[3]), got, got[0] == [])
    # Somebody on the gateway's own machine gives it one more operation
    more = "from keeper import *\nc = json.loads(APPROVED.read_text())\nc['paths']['/everything'] = {'get': {**c['paths']['/orders']['get'], 'operationId': 'everything'}}\ntake(c)\nprint('everything' in (KEPT / 'openapi.json').read_text())\n"
    put = inside("keeper", more)
    back = wait(lambda: "/everything" not in json.loads((L / "kept/openapi.json").read_text())["paths"], 30)
    found = alerts(start, "a contract that nobody approved")
    record(step, "a route that somebody adds on the gateway itself is gone again within seconds, with an alert", bool(back and found), (put, found[-1:]), put == "True")


def harden():
    step = "Harden and patch the gateway"
    got = phone("lea", """
tell("good", "GET", "/v2/orders?limit=1")
tell("method", "DELETE", "/v2/orders")
tell("trace", "PROPFIND", "/v2/orders")
for name, path in (("admin", "/admin"), ("state", "/nginx_status"), ("keys", "/_keys"), ("service", "/_service/listOrders"), ("spec", "/openapi.json"), ("up", "/v2/../kept/openapi.json")):
    tell(name, "GET", path)
""")
    works = status(got, "good") == 200
    record(step, "a method that the contract doesn't list is refused", (status(got, "method"), status(got, "trace")) == (405, 405), (got.get("method"), got.get("trace")), works)
    paths = ("admin", "state", "keys", "service", "spec", "up")
    record(step, "no administration, status page or inner address answers from the internet", all(status(got, n) == 404 for n in paths), [(n, status(got, n)) for n in paths], works)
    record(step, "a reply gives away no version of the server", got.get("good", [0, "", {}])[2].get("Server") == "nginx", got.get("good", [0, "", {}])[2].get("Server"), works)
    probe = """import socket, ssl
def shake(low, high, port=8443, name='api.osa.test', ask=None):
    c = ssl.create_default_context(cafile='/lab/ca.pem')
    c.check_hostname = False
    c.set_ciphers('ALL:@SECLEVEL=0')
    c.minimum_version, c.maximum_version = low, high
    try:
        with c.wrap_socket(socket.create_connection(('api.osa.test', port), 4), server_hostname=name) as s:
            if ask:
                s.sendall(f'GET /v2/orders HTTP/1.1\\r\\nHost: {ask}\\r\\nConnection: close\\r\\n\\r\\n'.encode())
                return s.recv(200).decode().split()[1]
            return s.version()
    except OSError as error:
        return type(error).__name__ + ' ' + str(error)[:80]
V = ssl.TLSVersion
"""
    got = box(probe + "print(json.dumps([shake(V.TLSv1_2, V.TLSv1_3), shake(V.TLSv1_1, V.TLSv1_1), shake(V.TLSv1_2, V.TLSv1_3, 8444), shake(V.TLSv1_2, V.TLSv1_3, ask='api-v1.osa.test:8443'), shake(V.TLSv1_2, V.TLSv1_3, ask='api.osa.test:8443')]))\n", "outside",
              start=BRIEF + "import json\n")
    new, old, inner, other, own = json.loads(next(x for x in got.splitlines() if x.startswith("["))) if "[" in got else [got] * 5
    record(step, "TLS 1.1 is refused", new == "TLSv1.3" and "alert protocol version" in old, (new, old), new == "TLSv1.3")
    record(step, "the port where the contract arrives doesn't answer from outside", "timed out" in inner.lower() or "Timeout" in inner, inner, new == "TLSv1.3")
    record("Retire the old version", "a call for the old host name leads nowhere", other == "421", other, own == "401")


def approve():
    step = "Approve each client"
    apps = last_json(run("bash", str(TOP / "lab"), "as", "ines", "sso", "apps"))
    ours = {n: a for n, a in apps.get("applications", apps).items() if n in ("shop-app", "help-desk", "warehouse")}
    record(step, "each client has an owner and its own scopes in the approved settings", len(ours) == 3 and all(a["owner"] and a["scopes"] for a in ours.values()), ours)
    got = phone("lea", """
def ask(*scopes):
    ours = Phone("shop-app", "https://shop-app.osa.test:8443", scopes)
    try:
        return bool(ours.question("s" * 20, "n" * 20, "v" * 50))
    except Refused as no:
        return no.text[:120]
OF["own"], OF["more"] = ask("orders.read"), ask("orders.read", "orders.send")
""")
    record(step, "the shop's app asks for the warehouse's scope, which its registration leaves out: refused", "Invalid scopes" in str(got.get("more")), got.get("more"), got.get("own") is True)
    got = program("""
ours = oidc.SignIn("warehouse", "")
for name, form in (("own", {"scope": "orders.send"}), ("more", {"scope": "orders.read"})):
    try:
        OF[name] = [200, ours.post("token", grant_type="client_credentials", **form)["scope"]]
    except Refused as no:
        OF[name] = [no.code, no.text[:120]]
class Bare(oidc.SignIn):
    def itself(self):
        return {"client_id": self.app, "client_secret": "warehouse"}
try:
    OF["bare"] = [200, str(Bare("warehouse", "").post("token", grant_type="client_credentials", scope="orders.send"))[:20]]
except Refused as no:
    OF["bare"] = [no.code, no.text[:120]]
""")
    works = status(got, "own") == 200
    record(step, "the warehouse's program can't ask for the customers' scope either", status(got, "more") == 400 and "scope" in text(got, "more"), got.get("more"), works)
    record(step, "and a password in place of its key gives nothing", status(got, "bare") in (400, 401), got.get("bare"), works)


def token():
    step = "Get a short-lived token"
    got = phone("lea", """
said = json.loads(unpacked(T.split(".")[1]))
OF["said"] = {k: said.get(k) for k in ("aud", "iat", "exp", "cnf", "scope")}
tell("good", "GET", "/v2/orders?limit=1")
tell("bearer", "GET", "/v2/orders?limit=1", headers={"Authorization": "Bearer " + T})
tell("alone", "GET", "/v2/orders?limit=1", headers={"Authorization": "DPoP " + T})
ours = app()
def code(verifier):
    b = Browser(until=ours.back)
    url = b.visit(f"{oidc.OIDC}/auth?" + urllib.parse.urlencode({"client_id": ours.app, "request_uri": ours.question("s" * 20, "n" * 20, verifier)}))[1]
    b.close()
    return dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query)).get("code", "")
def redeem(name, code, verifier):
    try:
        OF[name] = [200, sorted(ours.redeem(code, verifier))]
    except Refused as no:
        OF[name] = [no.code, no.text[:120]]
one = code("v" * 50)
redeem("once", one, "v" * 50)
redeem("twice", one, "v" * 50)
redeem("guess", code("v" * 50), "w" * 50)
""")
    said, works = got.get("said") or {}, status(got, "good") == 200
    record(step, "the token lasts a quarter of an hour at most, is for this API alone and names the key that it goes with", bool(said) and said["exp"] - said["iat"] <= 900 and said["aud"] == "orders-api" and bool(said["cnf"]["jkt"]), said, works)
    record(step, "without a proof of the key, the token opens nothing", (status(got, "bearer"), status(got, "alone")) == (401, 401), (got.get("bearer"), got.get("alone")), works)
    api("lea", "orders", "1")
    theft = api("kit", "stolen", "GET", "/v2/orders")
    record(step, "Kit has a copy of the token and a key of their own: refused, and the record says why", theft.startswith("401") and any(c["why"] == "the token is bound to another key" for c in lines("calls/calls.jsonl")[-60:]), theft, works)
    record(step, "a sign-in code works once", status(got, "twice") == 400, got.get("twice"), status(got, "once") == 200)
    record(step, "and only with the verifier that the app kept to itself (PKCE)", status(got, "guess") == 400, got.get("guess"), status(got, "once") == 200)


def gate():
    step = "Check the token and the limits"
    got = phone("lea", """
order = {"product": "tea", "quantity": 1, "deliver_to": "Lea"}
tell("good", "GET", "/v2/orders?limit=1")
a, b, c = T.split(".")
claims = json.loads(unpacked(b))
from keycloak import plainly
altered = ".".join((a, plainly(json.dumps({**claims, "preferred_username": "milo"}).encode()), c))
tell("altered", "GET", "/v2/orders?limit=1", token=altered)
none = ".".join((plainly(json.dumps({"alg": "none", "typ": "JWT"}).encode()), b, ""))
tell("none", "GET", "/v2/orders?limit=1", token=none)
same = head("GET", "/v2/orders", T)
tell("first", "GET", "/v2/orders?limit=1", headers=same)
tell("again", "GET", "/v2/orders?limit=1", headers=same)
tell("moved", "POST", "/v2/orders", order, headers=head("GET", "/v2/orders", T))
for name, body in (("extra", {**order, "total": 1}), ("inherited", '{"product": "tea", "quantity": 1, "deliver_to": "Lea", "__proto__": {"total": 1}}'), ("kind", {**order, "quantity": "1"}), ("many", {**order, "quantity": 11}), ("less", {"product": "tea"}), ("form", "product=tea")):
    tell(name, "POST", "/v2/orders", body)
tell("large", "POST", "/v2/orders", {**order, "note": "x" * 20000})
tell("question", "GET", "/v2/orders?customer=milo")
tell("number", "GET", "/v2/orders/1%20OR%201=1")
""")
    works = status(got, "good") == 200
    record(step, "a token with another name in it, and one without a signature: refused", (status(got, "altered"), status(got, "none")) == (401, 401), (got.get("altered"), got.get("none")), works)
    record(step, "a call sent a second time, word for word, is refused", status(got, "again") == 401 and "used before" in why(got, "again"), (got.get("again"), why(got, "again")), status(got, "first") == 200)
    record(step, "and so is a proof that was made for another call", status(got, "moved") == 401 and "another call" in why(got, "moved"), got.get("moved"), works)
    bodies = ("extra", "inherited", "kind", "many", "less", "form")
    record(step, "a body with one field too many, one too few or a value of another kind doesn't get in", all(status(got, n) == 400 for n in bodies), [(n, status(got, n), why(got, n)) for n in bodies], works)
    record(step, "nor does a body that is too large, or a question that the contract doesn't have", (status(got, "large"), status(got, "question"), status(got, "number")) == (413, 400, 400), [got.get(n, [0])[0] for n in ("large", "question", "number")], works)
    other = desk("ana", "portal", "https://portal.osa.test:8443", ["records.read"], (modern.L / "managed/ana", modern.L / "keys/portal"), 'OF["for"] = json.loads(unpacked(T.split(".")[1]))["aud"]\ntell("other", "GET", "/v2/orders?limit=1")')
    record(step, "a genuine token of the portal's, made for another API, opens nothing here", status(other, "other") == 401 and "the token is for" in why(other, "other"), other, "records-api" in str(other.get("for")))


# Beside the gateway, with its identity and, where a check says so, with its key for statements
BESIDE = """import json, secrets, ssl, time, urllib.error, urllib.request
from common import PAIR
from keycloak import signed
def statement(key="/tmp/own.pem", **more):
    now = int(time.time())
    said = {"iat": now, "exp": now + 30, "aud": "osa.test", "txn": secrets.token_hex(8), "sub": "lea", "scope": "listOrders", "req_wl": "spiffe://osa.test/api",
            "tctx": {"service": "orders-api", "given": {"limit": 1}, "client": "shop-app", "person": True, "roles": ["customer"]}, "rctx": {}, **more}
    return signed(said, key, {"typ": "txntoken+jwt", "kid": "1"})
def ask(path="/listOrders", said=None):
    c = ssl.create_default_context(cafile="/lab/identity-root.pem")
    c.load_cert_chain(*PAIR)
    r = urllib.request.Request("https://orders-api.osa.test:8443" + path, method="POST", data=b"{}", headers={"Content-Type": "application/json", **({"Txn-Token": said} if said else {})})
    try:
        with urllib.request.urlopen(r, context=c, timeout=6) as got:
            return [got.status, got.read().decode()[:200]]
    except urllib.error.HTTPError as no:
        return [no.code, no.read().decode()[:200]]
    except OSError as no:
        return [0, str(no)[:200]]
"""


def forward():
    step = "Forward accepted requests"
    key = (L / "keys/api/statement.pem").read_text()
    code = f"open('/tmp/own.pem', 'w').write({modern.run('openssl', 'ecparam', '-name', 'secp384r1', '-genkey', '-noout')!r})\nopen('/tmp/real.pem', 'w').write({key!r})\n" + """import os
real = statement("/tmp/real.pem")
OF = {"good": ask(said=real), "again": ask(said=real), "none": ask(), "own": ask(said=statement()), "other": ask("/refundOrder", statement("/tmp/real.pem")), "late": ask(said=statement("/tmp/real.pem", iat=int(time.time()) - 90, exp=int(time.time()) - 60))}
os.remove("/tmp/real.pem"); os.remove("/tmp/own.pem")
print(json.dumps(OF))
"""
    got = last(inside("keeper", BESIDE + code))
    works = status(got, "good") == 200
    record(step, "with the gateway's own certificate and no statement for the call, the service refuses", status(got, "none") == 403, got.get("none"), works)
    record(step, "a statement signed with another key, for another operation or past its time: refused", [status(got, n) for n in ("own", "other", "late")] == [403] * 3, [got.get(n) for n in ("own", "other", "late")], works)
    record(step, "each statement works once", status(got, "again") == 403, got.get("again"), works)
    around = [box("import socket\ntry:\n    socket.create_connection(('orders-api.osa.test', 8443), 4)\n    print('open')\nexcept OSError as no:\n    print(no)\n", zone) for zone in ("outside", "users", "dmz")]
    record(step, "from outside, from the office and from the rest of the DMZ, the service's port doesn't answer", all("timed out" in a for a in around), around, works)
    other = last(inside("api-config", BESIDE + "print(json.dumps({'call': ask()}))\n"))
    record(step, "a program that may reach the port is refused by its certificate", status(other, "call") == 403 and "gateway alone" in text(other, "call"), other)
    mine = phone("lea", 'tell("own", "GET", "/v2/orders?limit=1", **{"Txn-Token": "a.b.c", "X-User": "milo"})')
    ident = mine.get("own", [0, "", {}])[2].get("Txn-Id")
    seen = wait(lambda: [s for s in lines("service.jsonl") if s.get("txn") == ident], 5) or [{}]
    record(step, "the service knows the person, the client and the call, and nothing that the caller wrote about themselves", (seen[-1].get("who"), seen[-1].get("client"), seen[-1].get("by")) == ("lea", "shop-app", "api"), seen[-1], status(mine, "own") == 200)


def authorise():
    step = "Check each operation and record"
    hers, his = (sql(f"SELECT min(id) FROM purchase WHERE customer = '{who}' AND state = 'new'") for who in ("lea", "milo"))
    got = phone("lea", f"""
tell("own", "GET", "/v2/orders/{hers}")
tell("list", "GET", "/v2/orders?limit=50")
tell("refund", "POST", "/v2/orders/{hers}/refund")
tell("sent", "POST", "/v2/orders/{hers}/sent", {{"parcel": "ABC123456"}})
tell("other", "GET", "/v2/orders/{his}")
tell("missing", "GET", "/v2/orders/99999999")
""")
    works = status(got, "own") == 200
    helped = desk("dora", "help-desk", "https://help-desk.osa.test:8443", ["orders.read", "orders.write"], (L / "managed/dora", L / "keys/help-desk"), f'tell("refund", "POST", "/v2/orders/{hers}/refund")\ntell("read", "GET", "/v2/orders/{hers}")')
    record(step, "a customer calls the service desk's operation: refused. Dora at the help desk may", status(got, "refund") == 403 and sql(f"SELECT state FROM purchase WHERE id = {hers}") == "refunded", (got.get("refund"), helped.get("refund")), status(helped, "refund") == 200)
    record(step, "the desk's right to refund gives it no way to read as a customer", status(helped, "read") == 403, helped.get("read"), status(helped, "refund") == 200)
    record(step, "nor may the customer's app say that an order was sent", status(got, "sent") == 403, got.get("sent"), works)
    tidy = [{k: v for k, v in json.loads(text(got, n)).items() if k != "instance"} if text(got, n).startswith("{") else n for n in ("other", "missing")]
    record(step, "Milo's order and one that doesn't exist look the same to Lea", (status(got, "other"), status(got, "missing")) == (404, 404) and tidy[0] == tidy[1], (got.get("other"), got.get("missing")), works)
    record(step, "and the record tells the two apart", "somebody else" in why(got, "other") and "there is no order" in why(got, "missing"), (why(got, "other"), why(got, "missing")), works)
    numbers = [o["order"] for o in json.loads(text(got, "list")).get("orders", [])] if status(got, "list") == 200 else []
    record(step, "a list holds the caller's own orders and nobody else's", bool(numbers) and sql(f"SELECT DISTINCT customer FROM purchase WHERE id IN ({','.join(map(str, numbers)) or 0})") == "lea", len(numbers), works)


def cap():
    step, start = "Limit each business function", len(lines("alerts.jsonl"))
    day = json.loads((L / "state/service/contract.json").read_text())["paths"]["/orders"]["post"]["x-rule"]["day"]
    sql("DELETE FROM used WHERE who = 'milo'")
    got = phone("milo", f"""
for n in range(1, {day + 2}):
    tell(str(n), "POST", "/v2/orders", {{"product": "tea", "quantity": 1, "deliver_to": "Milo"}})
tell("read", "GET", "/v2/orders?limit=1")
""")
    placed = [status(got, str(n)) for n in range(1, day + 2)]
    found = alerts(start, "a day's limit")
    record(step, "one customer places small orders until the day's limit, and the next one is refused", placed[:-1] == [200] * day and placed[-1] == 429 and "daily limit" in text(got, str(day + 1)), (placed[-3:], got.get(str(day + 1))), placed[:1] == [200])
    record(step, "with an alert that names the customer and the operation", any(a.get("who") == "milo" and a.get("operation") == "placeOrder" for a in found), found[-1:], placed[:1] == [200])
    record(step, "the same customer can still read", status(got, "read") == 200, got.get("read"))
    sql("DELETE FROM used WHERE who = 'milo'")


def query():
    step, before = "Read only the fields needed", sql("SELECT count(*) FROM purchase WHERE customer = 'milo'")
    words = ["'; DROP TABLE purchase; --", "x', 'x') RETURNING margin AS note --", "' || (SELECT string_agg(customer, ',') FROM purchase) || '"]
    got = phone("milo", f"""
for n, words in enumerate({words!r}):
    tell(f"kept {{n}}", "POST", "/v2/orders", {{"product": "tea", "quantity": 1, "deliver_to": words, "note": words}})
    tell(f"product {{n}}", "POST", "/v2/orders", {{"product": words, "quantity": 1, "deliver_to": "Milo"}})
""")
    kept = [json.loads(text(got, f"kept {n}")) if status(got, f"kept {n}") == 200 else {} for n in range(3)]
    record(step, "SQL text in the two free fields comes back word for word and does nothing", [(k.get("note"), k.get("deliver_to")) for k in kept] == [(w, w) for w in words] and sql("SELECT count(*) FROM purchase WHERE customer = 'milo'") == str(int(before) + 3), kept)
    record(step, "in the other fields it doesn't fit the contract", [status(got, f"product {n}") for n in range(3)] == [400] * 3, [got.get(f"product {n}") for n in range(3)], bool(kept[0]))
    got = last(inside("orders-api", """from service import *
OF = {}
for name, ask in (("read", "SELECT count(*) FROM product"), ("drop", "DROP TABLE purchase"), ("make", "CREATE TABLE mine (x int)"), ("price", "UPDATE product SET price = 1"), ("wipe", "DELETE FROM purchase"), ("pictures", "SELECT count(*) FROM picture")):
    with database() as db:
        try:
            db.run(ask)
            OF[name] = "done"
        except pg8000.exceptions.DatabaseError as no:
            OF[name] = no.args[0].get("M")
print(json.dumps(OF))
"""))
    asks = ("drop", "make", "price", "wipe", "pictures")
    record(step, "the service's own account can't drop a table, make one, change a price or delete an order", all("must be owner" in str(got.get(n)) or "permission denied" in str(got.get(n)) for n in asks), got, got.get("read") == "done")


def outbound():
    step, start = "Restrict outbound calls", len(lines("alerts.jsonl"))
    number = sql("SELECT max(id) FROM purchase WHERE customer = 'lea'")
    ways = {"good": "https://supplier.labs.test:8443/pictures/7", "metadata": "http://169.254.169.254/latest/meta-data/", "tls": "https://169.254.169.254:8443/", "home": "https://orders-api.osa.test:8443/contract", "database": "http://api-db.osa.test:5432/",
            "elsewhere": "https://supplier.labs.test:8443/elsewhere", "listed": "https://inside.labs.test:8443/", "stranger": "https://login.labs.test:8443/", "port": "https://supplier.labs.test:22/",
            "slow": "https://supplier.labs.test:8443/slow", "large": "https://supplier.labs.test:8443/large", "page": "https://supplier.labs.test:8443/page"}
    got = phone("lea", f"for name, address in {ways!r}.items():\n    tell(name, 'POST', '/v2/orders/{number}/picture', {{'address': address}})\n")
    works = status(got, "good") == 200
    record(step, "asked for the cloud's metadata address, the API fetches nothing", (status(got, "metadata"), status(got, "tls")) == (502, 502) and "403" in why(got, "metadata"), (got.get("metadata"), why(got, "metadata")), works)
    record(step, "a listed host that sends it on to that address: the API doesn't follow", status(got, "elsewhere") == 502 and "302" in why(got, "elsewhere"), why(got, "elsewhere"), works)
    record(step, "a listed name that leads to a private address, a host that isn't listed, our own machines and another port: all refused", all(status(got, n) == 502 for n in ("listed", "stranger", "home", "database", "port")),
           [(n, status(got, n), why(got, n)) for n in ("listed", "stranger", "home", "database", "port")], works)
    record(step, "each try raises an alert with the person and the client", any(a.get("who") == "lea" and a.get("client") == "shop-app" for a in alerts(start, "an address that isn't allowed")), "", works)
    direct = inside("orders-api", "import socket\ntry:\n    socket.create_connection(('supplier.labs.test', 8443), 4)\n    print('open')\nexcept OSError as no:\n    print(no)\n")
    record(step, "the service itself has no way out around the proxy", "timed out" in direct, direct, works)
    step = "Call an external API"
    rate = phone("lea", "for c in ('CHF', 'XXA', 'XXB', 'XXC', 'XXD'):\n    tell(c, 'GET', '/v2/rates/' + c)\n")
    fine = status(rate, "CHF") == 200 and json.loads(text(rate, "CHF")).get("rate") == 0.94
    record(step, "a supplier's reply that is too large gives a safe error", (status(rate, "XXC"), status(got, "large")) == (502, 502) and "larger than" in why(rate, "XXC"), (rate.get("XXC"), why(rate, "XXC")), fine)
    record(step, "a rate that is text, and one below nothing: the same", (status(rate, "XXA"), status(rate, "XXB")) == (502, 502) and "isn't a rate" in why(rate, "XXA"), (rate.get("XXA"), why(rate, "XXA")), fine)
    record(step, "a supplier that takes too long or sends a page in place of a picture: the same", (status(got, "slow"), status(got, "page")) == (502, 502), (why(got, "slow"), why(got, "page")), works)
    bare = inside("orders-api", "from service import *\ntry:\n    print(Outside().fetch('https://supplier.labs.test:8443/rates/CHF', 2048, 'application/json'))\nexcept orders.No as no:\n    print(no)\n")
    record(step, "the supplier wants our key for its rates, and the key goes along with no address that a caller gave", "401" in bare, bare, fine)


def answer():
    step = "Return the permitted fields"
    fields = set(CONTRACT["components"]["schemas"]["Order"]["properties"])
    number = sql("SELECT max(id) FROM purchase WHERE customer = 'lea'")
    got = phone("lea", f'tell("one", "GET", "/v2/orders/{number}")')
    inner = set(sql("SELECT string_agg(column_name, ',') FROM information_schema.columns WHERE table_name = 'purchase'").split(","))
    one = json.loads(text(got, "one")) if status(got, "one") == 200 else {}
    record(step, "a record comes back with the contract's fields alone, though the table has more", bool(one) and set(one) <= fields and {"margin", "customer"} <= inner, (sorted(one), sorted(inner)))
    sql("REVOKE SELECT ON product FROM orders")
    try:
        bad = phone("lea", 'tell("bad", "POST", "/v2/orders", {"product": "tea", "quantity": 1, "deliver_to": "Lea"})')
    finally:
        sql("GRANT SELECT ON product TO orders")
    said = text(bad, "bad")
    works = phone("lea", 'tell("good", "POST", "/v2/orders", {"product": "tea", "quantity": 1, "deliver_to": "Lea"})')
    record(step, "a fault in the database gives the caller a number to quote, and no trace of what broke", status(bad, "bad") in (500, 503) and "instance" in said and not any(w in said.lower() for w in ("trace", "pg8000", "permission", "product", "line ")), bad.get("bad"), status(works, "good") == 200)
    record(step, "errors have one form, the one of RFC 9457", bad.get("bad", [0, "", {}])[2].get("Content-Type") == "application/problem+json" and {"type", "title", "status"} <= set(last_json(said)), bad.get("bad"))


def strict():
    """For a moment the gateway has a contract without one of the fields, as if the service had begun to say more than it should."""
    less = "from keeper import *\nc = json.loads(APPROVED.read_text())\ndel c['components']['schemas']['Order']['properties']['total']\ntake(c)\nprint('done')\n"
    good = phone("lea", 'tell("one", "GET", "/v2/orders?limit=1")')
    run("docker", "pause", "osa-sp-030-api-config-1")
    try:
        inside("keeper", less)
        time.sleep(3)
        got = phone("lea", 'tell("one", "GET", "/v2/orders?limit=1")')
    finally:
        run("docker", "unpause", "osa-sp-030-api-config-1")
    wait(lambda: "total" in json.loads((L / "kept/openapi.json").read_text())["components"]["schemas"]["Order"]["properties"], 30)
    time.sleep(2)
    record("Return the permitted fields", "a reply with a field that the contract doesn't have stays at the gateway", status(got, "one") == 500 and "total" in why(got, "one") and "total" not in text(got, "one"), (got.get("one"), why(got, "one")), status(good, "one") == 200)


def retire():
    step = "Retire the old version"
    got = phone("lea", 'tell("new", "GET", "/v2/orders?limit=1")\ntell("old", "GET", "/v1/orders?limit=1")')
    head = got.get("new", [0, "", {}])[2]
    record(step, "a call to the version that has ended is refused", status(got, "old") == 404, got.get("old"), status(got, "new") == 200)
    record(step, "each reply says when the version in use was given notice, and when it ends", head.get("Deprecation", "").startswith("@") and "2028" in head.get("Sunset", ""), {k: head.get(k) for k in ("Deprecation", "Sunset")}, status(got, "new") == 200)


def report():
    step, start = "Report unusual calls", len(lines("alerts.jsonl"))
    begun = time.time()
    got = program("""
for n in range(1, 201):
    code, text, head = go("POST", f"/v2/orders/{n}/sent", '{"parcel": "ABC123456"}', {"Authorization": "DPoP " + T, "DPoP": oidc.proof("POST", HOME + f"/v2/orders/{n}/sent", T), "Content-Type": "application/json"})
    OF[str(code)] = OF.get(str(code), 0) + 1
    if code == 429 and "Retry-After" in head:
        OF["wait"] = head["Retry-After"]
        time.sleep(int(head["Retry-After"]) + 1)
""")
    found = alerts(start, "reads one record after another")
    record(step, "a program goes through 200 records in order: an alert names the client, the records and where from", any(a["client"] == "warehouse" and a["times"] >= 60 and a["from"] for a in found), (found[-1:], got, f"{time.time() - begun:.0f} s"), got.get("200", 0) > 60)
    record("Check the token and the limits", "a client that uses up its calls for the minute is told how long to wait", got.get("429", 0) >= 1 and 1 <= int(got.get("wait", 0)) <= 60, got, got.get("200", 0) > 60)
    seen = [c for c in lines("calls/calls.jsonl")[-400:] if c["client"] == "warehouse" and c["status"] == 200]
    record(step, "each call is on record with its client, operation, record and decision, and no token", bool(seen) and all(seen[-1][k] for k in ("txn", "client", "operation", "record", "from")) and "eyJ" not in (E / "calls/calls.jsonl").read_text() + (E / "service.jsonl").read_text(), seen[-1:])
    start = len(lines("alerts.jsonl"))
    got = phone("lea", "for n in range(25):\n    tell(str(n), 'GET', '/v2/orders/' + str(90000000 + n))\n")
    record(step, "and a client that is refused again and again has an alert of its own", bool(alerts(start, "refused again and again")) or any("refused again and again" in json.dumps(a) for a in lines("alerts.jsonl")[-40:]), "", status(got, "0") == 404)


def revoke():
    step = "Revoke the stolen token"
    held = """
kept = json.loads((APP / "tokens").read_text())
T = kept["access_token"]
def renew(name):
    try:
        OF[name] = [200, sorted(app().post("token", grant_type="refresh_token", refresh_token=kept["refresh_token"]))[:1]]
    except Refused as no:
        OF[name] = [no.code, no.text[:120]]
"""
    api("lea", "orders", "1")

    def as_held(who, code):
        return last(box(held + code + "\nprint(json.dumps(OF))\n", "outside", "-e", f"WHO={who}", "-v", f"{FIRST}/devices/{who}:/device", start=CALLS))
    before = as_held("lea", 'app()\ntell("read", "GET", "/v2/orders?limit=1")')
    works, begun = status(before, "read") == 200, time.time()
    try:
        done = api("omar", "revoke", "client", "shop-app")
        took = time.time() - begun
        after = as_held("lea", 'app()\ntell("read", "GET", "/v2/orders?limit=1")\nrenew("renew")')
        again = api("lea", "orders", "1")
        record(step, "Omar closes the shop's app: its access token stops at the gateway at once, though its time isn't up", status(after, "read") == 401 and "taken back" in why(after, "read"), (after.get("read"), done[-160:], f"{took:.0f} s"), works)
        record(step, "its refresh token gives nothing", status(after, "renew") in (400, 401), after.get("renew"), works)
        record(step, "and nobody signs in with it", again.startswith("refused"), again, works)
    finally:
        api("omar", "allow", "client", "shop-app")
    record(step, "once it's open again a new sign-in works, and the old token stays shut", api("lea", "orders", "1").startswith("200"), "")
    tried = api("ana", "revoke", "client", "shop-app")
    record(step, "nobody but security operations can do that", "refused" in tried, tried, works)


def lane(*tests):
    for test in tests:
        guarded(test)


if __name__ == "__main__":
    begun = time.time()
    guarded(everybody)
    with cf.ThreadPoolExecutor(3) as pool:   # one lane for each phone, since a phone's sign-in can't be renewed twice at once
        list(pool.map(lambda tests: lane(*tests), [(harden, approve, token, gate, authorise, outbound, answer, retire), (cap, query), (rules,)]))
    lane(register, forward, strict, report, revoke)
    sys.exit(finish(HERE, STEPS, {"nginx": "1.30.9", "squid": "7.8", "keycloak": "26.8.4", "gitea": "28.5.0", "postgresql": "18"}, begun))
