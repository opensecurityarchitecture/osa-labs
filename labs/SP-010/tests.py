#!/usr/bin/env python3
"""Tries the sixteen steps of SP-010, each with the test the pattern gives for it. Run it with: lab test"""

import calendar
import concurrent.futures as cf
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
    ("guard", "Protect the identity platform", "A hardware module for the signing keys, and a second person for each change"),
    ("kinds", "Set a source per identity type", ""),
    ("create", "Create accounts from HR records", ""),
    ("prove", "Verify the person's identity", "Identity proofing with a liveness check, which needs a camera and a person"),
    ("bind", "Issue a sign-in method", "The same with a browser and a hardware key. A program that keeps the browser's rules stands in here"),
    ("ask", "Approve extra access", ""),
    ("enter", "Single sign-on", "Risk from the device itself, such as a missing update"),
    ("trust", "Accept a partner's sign-in", ""),
    ("tell", "Confirm the user's identity", ""),
    ("decide", "Authorise each request", ""),
    ("move", "Update access on a job change", ""),
    ("leave", "Close the account everywhere", ""),
    ("reset", "Replace a lost sign-in method", "The telephone call itself. A file stands in for the phone"),
    ("review", "Review access rights", ""),
    ("watch", "Report sign-ins and changes", "The SIEM, which SP-031's lab will bring"),
    ("rebuild", "Restore the directory", "Kerberos and its krbtgt key, which a directory from Microsoft has. A copy on a medium of its own"),
]
L, E, KEYS, SIGN_IN = LAB / "sp-010", LAB / "evidence/sp-010", LAB / "keys-service", LAB / "sign-in"
ME = (os.environ["LAB_UID"], os.environ["LAB_GID"])
RUN = f"{int(time.time()) % 100000:05d}".translate(str.maketrans("0123456789", "abcdefghij"))   # each run hires people of its own
ONE, TWO = "una" + RUN, "duo" + RUN


def run(*args, stdin=None, timeout=90):
    try:
        out = subprocess.run(args, input=stdin or "", capture_output=True, text=True, timeout=timeout)
        return (out.stdout + out.stderr).strip()
    except subprocess.TimeoutExpired:
        return "timed out"


def desk(who, *cmd, zone=None, stdin=None, have="", timeout=90, name=None):
    """Somebody's own desk, as base/desk.sh makes it, for the people that a test hires as well."""
    zone = zone or {"idris": "admin", "vera": "outside"}.get(who, "users")
    for kind in ("devices", "phones"):
        (L / kind / who).mkdir(parents=True, exist_ok=True)
    firm = ["-e", "FIRM=1", "-v", f"{KEYS}/people/vera.pem:/me.pem:ro", "-v", f"{KEYS}/people/vera-key.pem:/me-key.pem:ro"] if who == "vera" else []
    return run("docker", "run", "--rm", "-i", *(["--name", name] if name else []), "--network", f"osa-{zone}", "-u", ":".join(ME), "--cap-drop", "ALL", "--read-only", "--tmpfs", "/tmp:mode=1777", "-e", f"WHO={who}", "-e", f"WITH={have}",
               "-v", f"{LAB}/network/hosts:/etc/hosts:ro", "-v", f"{L}/lab:/lab:ro", "-v", f"{L}/devices/{who}:/device", "-v", f"{L}/phones/{who}:/phone:ro", *firm, "osa-people:lab", *cmd, stdin=stdin, timeout=timeout)


def office(who, *cmd, **more):
    return desk(who, "office", *cmd, **more)


def program(who, code, **more):
    """Python on somebody's desk, with their passkeys."""
    return desk(who, "python", "-B", "-", stdin="import sys\nsys.path.insert(0, '/')\nfrom device import *\n" + code, **more)


def inside(service, code):
    return run("docker", "exec", "-i", f"osa-sp-010-{service}-1", "python", "-B", "-", stdin="import sys\nsys.path.insert(0, '/')\n" + code)


def setup(code):
    """The setup's own account, whose key the custodians would hold."""
    return run("docker", "run", "--rm", "-i", "--network", "osa-admin", "-e", "SIGN_IN=https://login.osa.test:8444", "-u", ":".join(ME), "-v", f"{LAB}/network/hosts:/etc/hosts:ro", "-v", f"{L}/lab:/lab:ro", "-v", f"{SIGN_IN}/setup:/setup:ro",
               "osa-people:lab", "python", "-B", "-", stdin="import sys, json\nsys.path.insert(0, '/')\nfrom keycloak import *\nme = Client('setup', key='/setup/key.pem', realm='master')\n" + code)


def wait(ready, seconds=30):
    until = time.time() + seconds
    while time.time() < until:
        if got := ready():
            return got
        time.sleep(0.4)
    return ready()


def lines(file):
    return [json.loads(x) for x in (E / file).read_text().splitlines()] if (E / file).exists() else []


def said(text):
    try:
        return json.loads(text)
    except ValueError:
        return {"why": text}


def code_of(who):
    file = L / "phones" / who / "messages"
    return (re.findall(r"your code is (\w+)", file.read_text()) or [None])[-1] if file.exists() else None


def enrol(who):
    """Passkeys for somebody who has none on this device yet."""
    if not list((L / "devices" / who).glob("*.json")):
        got = office(who, "enrol", wait(lambda: code_of(who)) or "no code came")
        if "your passkey is on this device" not in got:
            raise RuntimeError(f"{who} got no passkey: {got[-300:]}")


def hire(who, job="Developer", *more):
    return office("hana", "hire", who, job, "paul", *more)


def held(who, app):
    """Whether an application that keeps accounts has an open one for somebody."""
    file = L / f"state/{app}/{app}-accounts.json"   # it comes with the first account
    return file.exists() and json.loads(file.read_text()).get(who, {}).get("active", False)


def everybody():
    """The people who work in these tests make their keys first, as they would on their first day."""
    with cf.ThreadPoolExecutor(4) as pool:
        list(pool.map(enrol, ("hana", "paul", "noor", "dora", "idris", "ana", "ravi")))


def guard():
    step = "Protect the identity platform"
    keys, kept = office("idris", "admin", "/keys"), office("idris", "admin", "/components?type=org.keycloak.keys.KeyProvider")
    works = '"ES384"' in keys and "ecdsa-generated" in kept
    private = [v for c in json.loads(kept) for k, v in c["config"].items() if "private" in k.lower() or k == "secret"] if works else ["?"]
    record(step, "an administrator sees which signing keys there are, and no private half", works and all(set(v[0]) == {"*"} for v in private) and "PRIVATE" not in keys, private)
    got = program("ana", "try:\n    print(Browser().load('https://login.osa.test:8444/admin/realms/lab')[0])\nexcept OSError as error:\n    print('refused:', error)\n")
    record(step, "the administration doesn't answer an ordinary laptop", "timed out" in got, got, works)
    got = program("ana", "print(Browser().load('https://login.osa.test:8443/admin/realms/lab')[0], Browser().load('https://login.osa.test:8443/realms/master/.well-known/openid-configuration')[0], Browser().load('https://login.osa.test:8443/realms/lab/.well-known/openid-configuration')[0])\n")
    record(step, "nor through the door that people sign in at", got == "403 403 200", got)
    got = program("ana", "print(*(Browser().load('https://login.osa.test:8443/realms/' + path)[0] for path in ('lab/scim/v2/Users', 'lab;x/scim/v2/Users', 'lab%3Bx/scim/v2/Users', 'lab//scim/v2/Users', 'lab/clients-registrations/default', 'master;x/.well-known/openid-configuration')))\n")
    record(step, "nor does the interface that manages accounts, under any of its spellings", got == "403 403 403 403 403 403", got)
    got = office("ravi", "admin", "/keys", zone="admin")
    record(step, "somebody without the role gets nothing there, on the right computer", "403" in got, got, works)
    first = SIGN_IN / "first.env"
    record(step, "the account that the server came with is gone", not first.exists() and setup("print(me.admin('/clients?clientId=first', realm='master'))") == "[]", first)


def create():
    step, begun = "Create accounts from HR records", time.time()
    done = hire(ONE)
    made = wait(lambda: [x for x in lines("people.jsonl") if x.get("event") == "account made" and x["who"] == ONE])
    enrol(ONE)
    mine = said(office(ONE, "open", "people"))
    record(step, "a new employee has an account within seconds, with the birthright role only", bool(made) and mine.get("roles") == ["staff"], (done[-120:], mine))
    record(step, "and with that they can use the leave system and no other", '"you"' in office(ONE, "open", "leave") and "no open account" in office(ONE, "open", "expenses"), f"{time.time() - begun:.0f} s")
    # An application that is away while somebody starts, or changes jobs, holds the change up and doesn't lose it
    late, away = "late" + RUN, "osa-sp-010-expenses-1"
    run("docker", "stop", "-t", "2", away)
    try:
        hire(late)
        half = wait(lambda: [x for x in lines("people.jsonl") if x.get("event") == "account made" and x["who"] == late])
        time.sleep(4)
        waits = not code_of(late)
    finally:
        run("docker", "start", away)
    sent = wait(lambda: code_of(late), 40)
    enrol(late)
    record(step, "an application is away while somebody starts: the code comes once it is back, and it works", bool(sent) and said(office(late, "open", "people")).get("roles") == ["staff"], sent and "a code came", bool(half) and waits)
    run("docker", "stop", "-t", "2", away)
    try:
        office("hana", "move", late, "Accountant")
        moved = wait(lambda: [x for x in lines("people.jsonl") if x.get("event") == "role given" and x["who"] == late and x["role"] == "expenses-pay"])
        deaf = not held(late, "expenses")
    finally:
        run("docker", "start", away)
    record("Update access on a job change", "an application that was away hears of the new job when it is back", wait(lambda: held(late, "expenses"), 40), late, bool(moved) and deaf)
    later = "three" + RUN
    hire(later, "Developer", time.strftime("%Y-%m-%d", time.gmtime(time.time() + 86400)))
    time.sleep(4)
    record(step, "somebody who starts tomorrow has no account today", not code_of(later) and setup(f"print(me.admin('/users?exact=true&username={later}'))") == "[]", code_of(later), bool(made))
    # The same person, and the program that makes accounts was off on their first day, as after a weekend without power
    people, file = "osa-sp-010-people-1", L / "state/people/people.json"
    run("docker", "stop", "-t", "2", people)
    try:
        kept = json.loads(file.read_text())
        there = later in kept["records"]
        kept["records"][later]["start"] = time.strftime("%Y-%m-%d", time.gmtime(time.time() - 3 * 86400))
        file.write_text(json.dumps(kept))
    finally:
        run("docker", "start", people)
    record(step, "the people service was off on somebody's first day: the account comes once it is back", bool(wait(lambda: code_of(later), 40)), code_of(later) and "a code came", there)
    got = inside("people", "from people import *\ntry:\n    scim('/Users', 'POST', {'schemas': ['urn:ietf:params:scim:schemas:core:2.0:User'], 'userName': 'nobodys', 'active': True, 'name': {'givenName': 'No', 'familyName': 'Body'}, 'emails': [{'value': 'nobodys@osa.test', 'primary': True}]})\n    print('made')\nexcept Refused as error:\n    print(error)\n")
    record("Set a source per identity type", "the directory refuses an account without a source and an owner", got.startswith("400"), got, bool(made))


def bind():
    step = "Issue a sign-in method"
    kept = [json.loads(f.read_text()) for f in (L / f"devices/{ONE}").glob("*.json")]
    record(step, "a passkey on the device, and a spare key that opens the door alone or as the second", sorted((k["spare"], k["alone"]) for k in kept) == [(False, True), (True, False), (True, True)], [(k["spare"], k["alone"]) for k in kept])
    old = code_of(ONE)
    # On a device without a passkey, so that the code is the only way in
    got = program(ONE, f"b = Browser(keys=Keys('/tmp')); b.cookies.clear()\ntry:\n    print(b.visit('https://people.osa.test:8443/enrol', name='{ONE}', code='{old}'))\nexcept Stopped as no:\n    print('refused:', no, len(b.seen))\n")
    record(step, "the code from the phone doesn't work a second time", got.startswith("refused: there is no passkey"), got[-160:], bool(old and kept))
    works = program(ONE, "b = Browser(); b.cookies.clear()\nprint(b.visit('https://leave.osa.test:8443/')[0], b.asks)\n")
    for how, says in ((["relay"], "A browser refuses that"), (["relay", "--rename"], "there is no passkey for login.labs.test")):
        run("docker", "rm", "-f", "osa-kit-copy")
        run("docker", "run", "-d", "--name", "osa-kit-copy", "--network", "osa-outside", "--ip", "203.0.113.50", "-u", ":".join(ME), "--cap-drop", "ALL", "--read-only", "--tmpfs", "/tmp:mode=1777", "-e", "DEVICE=/tmp", "-v", f"{LAB}/network/hosts:/etc/hosts:ro", "-v", f"{L}/lab:/lab:ro",
            "-v", f"{L}/keys/copy:/keys:ro", "osa-people:lab", *how)
        wait(lambda: "ready" in run("docker", "logs", "osa-kit-copy"), 10)
        page = program(ONE, "print('authenticateByWebAuthn' in Browser().load('https://login.labs.test:8443/')[2])\n")
        got = office(ONE, "visit", "https://login.labs.test:8443/")
        record(step, "on Kit's copy of the sign-in page, " + ("the page asks for our passkey and the browser refuses" if len(how) == 1 else "the page asks for a passkey of its own address and there is none"), says in got, got, page == "True" and works == "200 1")
        if len(how) == 1:
            careless = "class Careless(Browser):\n    def asked(self, at, page, what):\n        return super().asked('https://login.osa.test:8443/', page, what)\n"
            got = program(ONE, careless + "b = Careless(); b.cookies.clear()\nprint(b.visit('https://login.labs.test:8443/')[:2])\n")
            log = run("docker", "logs", "osa-kit-copy")
            record(step, "with a browser that signed anyway, our sign-in service refuses: the signature names the page it was made for", "Kit is in" not in log and "somebody is at /realms/lab/login-actions" in log, (got[-120:], log[-200:]), works == "200 1")
    run("docker", "rm", "-f", "osa-kit-copy")


def ask():
    step = "Approve extra access"
    short = office(ONE, "ask", "expenses-raise", "need it")
    asked = said(office(ONE, "ask", "expenses-raise", "I travel to the customers", "30"))
    own = office(ONE, "approve", "last")
    given = said(office("paul", "approve", str(asked.get("id"))))
    mine = said(office(ONE, "open", "people"))
    good = given.get("status") == "approved" and mine.get("roles") == ["expenses-raise", "staff"]
    record(step, "a request with a reason, approved by the role's owner, gives the role until a date", good and "expenses-raise" in mine.get("until", {}), (given, mine))
    record(step, "without a reason it's refused, and nobody approves their own", "say why" in short and "may not do this" in own, (short, own), good)
    got = office(ONE, "ask", "expenses-pay", "I could pay them as well", "30")
    noted = [x for x in lines("people.jsonl") if x.get("event") == "access refused" and x["who"] == ONE]
    record(step, "claiming and paying don't come together: refused, and on record", "may not come together" in got and bool(noted), got, good)
    record(step, "the new role works", '"did"' in office(ONE, "do", "expenses", "raise", "amount=40"), "")


def enter():
    step = "Single sign-on"
    got = program(ONE, "b = Browser(); b.cookies.clear()\na = b.visit('https://leave.osa.test:8443/')[0]\nc = b.visit('https://expenses.osa.test:8443/')[0]\nprint(a, c, b.asks)\nb.close()\n")
    record(step, "one sign-in opens both applications", got == "200 200 1", got)
    away = program(ONE, "b = Browser()\nprint(b.visit('https://expenses.osa.test:8443/')[0], b.asks)\nb.close()\n", zone="outside")
    record(step, "the same person outside is asked for the second key first", away == "200 1", away)
    fresh = "b = Browser(); b.cookies.clear()\ntry:\n    print(b.visit('https://expenses.osa.test:8443/{}')[0], b.asks)\nexcept Stopped as no:\n    print('refused:', no)\n"
    both, one = program(ONE, fresh.format(""), zone="outside"), program(ONE, fresh.format(""), zone="outside", have="device")
    record(step, "a fresh sign-in from outside takes both keys, and the device alone isn't enough", both == "200 2" and one.startswith("refused"), (both, one), both == "200 2")
    lower = "import urllib.parse\nb = Browser(until='https://login.osa.test:8443/'); b.cookies.clear()\nat = b.visit('https://expenses.osa.test:8443/')[1]\nb = Browser(); b.cookies.clear()\nb.load(at + '&acr_values=1')\nprint([u.split('?')[1][:90] for u in b.seen if 'error=' in u])\n"
    got = program(ONE, lower, zone="outside")
    record(step, "nobody can ask for less: a call that names a level of its own is refused", "error=invalid_request" in got, got, both == "200 2")


def trust():
    step, claims = "Accept a partner's sign-in", L / "state/partner/claims.json"
    fresh = "from office import MINE\nb = Browser(mine=MINE); b.cookies.clear()\nst, at, page = b.visit('https://expenses.osa.test:8443/?with=partner')\nprint(st, page if st in (200, 403) and page[:1] == '{' else words(page)[:300])\n"
    good = program("vera", fresh)
    record(step, "Vera signs in at her own firm and may read the claims, and nothing else", good.startswith("200") and re.search(r'"roles": \[\s*"expenses-look"\s*\]', good) is not None, good)
    works, tries = good.startswith("200"), {
        "a user outside the partner's own domain is refused": {"vera": {"email": "paul@osa.test"}}, "so is one whose address only looks right": {"vera": {"email": "vera@accountants.example.osa.test"}},
        "a statement signed with another key is refused": {"key": "other"}, "so is one from another issuer": {"vera": {"iss": "https://partner.osa.test"}}}
    try:
        for what, claim in tries.items():
            claims.write_text(json.dumps(claim))
            got = program("vera", fresh)
            record(step, what, not got.startswith("200") and "Traceback" not in got, got, works)
        claims.write_text(json.dumps({"vera": {"roles": ["expenses-pay", "identity-admin"], "groups": ["expenses-pay"], "realm_access": {"roles": ["expenses-pay"]}}}))
        got = program("vera", fresh)
        record(step, "roles that the partner claims count for nothing", got.startswith("200") and "expenses-pay" not in got, got, works)
    finally:
        claims.write_text("{}\n")


STOLEN = """import app, json, secrets, hashlib, time, urllib.parse
from keycloak import *
v = {verifier!r}
now = int(time.time())
form = {{"grant_type": "authorization_code", "code": {code!r}, "redirect_uri": app.ME + "/signed-in", "code_verifier": v, "client_id": app.APP, "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        "client_assertion": signed({{"iss": app.APP, "sub": app.APP, "aud": f"{{LOGIN}}/realms/{{REALM}}", "jti": secrets.token_hex(16), "iat": now, "exp": now + 30}}, "/keys/key.pem", {{"kid": "1"}})}}
try:
    print(json.loads(send(f"{{app.OIDC}}/token", "POST", urllib.parse.urlencode(form).encode())[0])["id_token"])
except Refused as error:
    print("refused:", error)
"""


def token(who, app):
    """A real token for one application, as somebody would have it who read that application's memory. Returns the token, and what a second use of the code gives."""
    ask = f"""import hashlib, secrets, urllib.parse
v = secrets.token_urlsafe(48)
at = "https://{app}.osa.test:8443/signed-in"
q = dict(client_id="{app}", response_type="code", scope="openid", redirect_uri=at, state="x", nonce="n", code_challenge_method="S256", code_challenge=plainly(hashlib.sha256(v.encode()).digest()))
b = Browser(until=at)
got = b.visit("https://login.osa.test:8443/realms/lab/protocol/openid-connect/auth?" + urllib.parse.urlencode(q))
print(v, dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(got[1]).query)).get("code"))
"""
    verifier, code = program(who, ask).split()[-2:]
    first = inside(app, STOLEN.format(verifier=verifier, code=code))
    return first, inside(app, STOLEN.format(verifier=verifier, code=code))


def bearer(app, held_token):
    return program("ana", f"import urllib.request, ssl\nr = urllib.request.Request('https://{app}.osa.test:8443/', headers={{'Authorization': 'Bearer {held_token}'}})\ntry:\n    print(urllib.request.urlopen(r, context=ssl.create_default_context(cafile='/lab/trust.pem'), timeout=20).status)\nexcept urllib.error.HTTPError as error:\n    print(error.code, error.read().decode())\n")


def tell():
    step = "Confirm the user's identity"
    mine, again = token(ONE, "leave")
    first, second = bearer("leave", mine), bearer("leave", mine)
    record(step, "a token is good once: the replay is refused", first == "200" and "used before" in second, (first, second), first == "200")
    record(step, "the code behind it is good once as well", again.startswith("refused"), again[:160], mine.count(".") == 2)
    other = token(ONE, "expenses")[0]
    got = bearer("leave", other)
    record(step, "one that was issued for another application is refused", "it was issued for expenses" in got, got, other.count(".") == 2 and bearer("expenses", other) == "200")
    head, body, seal = token(ONE, "leave")[0].split(".")
    forged = plain({**json.loads(unpack(body)), "preferred_username": "paul", "jti": "x"})
    record(step, "one that was changed on the way is refused", "signature doesn't match" in bearer("leave", f"{head}.{forged}.{seal}"), "", first == "200")
    record(step, "and so is one without a signature", "isn't a token of our sign-in service" in bearer("leave", plain({"alg": "none"}) + f".{forged}."), "", first == "200")


def plain(data):
    import base64
    return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")


def unpack(text):
    import base64
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def decide():
    step = "Authorise each request"
    works = '"did"' in office("ana", "do", "leave", "ask", "days=2")
    got = office("ana", "do", "leave", "settings", "days=60")
    noted = [x for x in lines("leave.jsonl") if x.get("who") == "ana" and x.get("asked") == "POST /settings" and x["answer"] == "no"]
    record(step, "an ordinary account calls an administrator's function: refused, with a line in the log", "may not do this" in got and bool(noted), got, works)
    got = office("ana", "do", "leave", "delete-everything")
    record(step, "a call that no rule names is refused as well", "nobody has" in got, got, works)
    got = inside("hr", "from common import *\nimport json\ntry:\n    print(program_call('https://leave.osa.test:8443/scim/v2/Users'))\nexcept (No, OSError) as no:\n    print('refused:', getattr(no, 'why', no))\n")
    record(step, "another program can't change the accounts in an application", got.startswith("refused"), got, held("ana", "leave"))


def move():
    step = "Update access on a job change"
    # The hard case: a code that was used twice has made the sign-in service forget that this person has a session at the expenses system
    where = f"u = me.admin('/users?exact=true&username={ONE}')[0]['id']\nprint(sorted({{c for s in me.admin(f'/users/{{u}}/sessions') for c in s.get('clients', {{}}).values()}}))\n"
    setup(where.split("print")[0] + "me.admin(f'/users/{u}/logout', 'POST')\n")
    (L / f"devices/{ONE}/cookies").unlink(missing_ok=True)
    office(ONE, "open", "expenses")
    known = setup(where)
    token(ONE, "expenses")
    forgot = setup(where)
    before = '"you"' in office(ONE, "open", "expenses")
    start = len(lines("changes.jsonl"))
    office("hana", "move", ONE, "Accountant")
    seen = wait(lambda: (lambda c: c if any(x["did"] == "CREATE" for x in c) else None)([x for x in lines("changes.jsonl")[start:] if x["to"] == "GROUP_MEMBERSHIP" and x["by"] == "people-service"]), 20) or []
    mine = said(office(ONE, "open", "people"))
    record(step, "the old role goes before the new one comes, in the directory's own record", [x["did"] for x in seen] == ["DELETE", "CREATE"] and mine.get("roles") == ["expenses-pay", "staff"], (seen, mine), before)
    got = office(ONE, "do", "expenses", "raise", "amount=40")
    record(step, "what the old job allowed is refused now", "may not do this" in got, got, '"did"' in office(ONE, "do", "expenses", "pay", "claim=1"))
    ended = [x for x in lines("expenses.jsonl") if x["who"] == ONE and x.get("event") == "session ended by the people service"]
    record(step, "a session ends even when the sign-in service had lost sight of it, after a code was used twice", bool(ended), (known, forgot), before and "expenses" in known and "expenses" not in forgot)


def leave():
    step = "Close the account everywhere"
    hire(TWO)
    enrol(TWO)
    # Signed in at both applications that keep accounts, and at the people service, in a browser that asks every half second
    watch = "import time\nb = Browser()\nprint([b.visit(f'https://{a}.osa.test:8443/')[0] for a in ('leave', 'people')], flush=True)\nb.close()\n" \
            "for _ in range(120):\n    codes = []\n    for a in ('leave', 'people'):\n        try:\n            codes.append('\"you\"' in b.load(f'https://{a}.osa.test:8443/mine' if a == 'leave' else f'https://{a}.osa.test:8443/')[2])\n        except Exception:\n            codes.append(False)\n" \
            "    if True not in codes:\n        print('out', time.time(), flush=True)\n        break\n    time.sleep(0.5)\nelse:\n    print('still in')\n"
    with cf.ThreadPoolExecutor(1) as pool:
        at_work = pool.submit(program, TWO, watch, name=f"osa-{TWO}")
        signed = wait(lambda: "[200, 200]" in run("docker", "logs", f"osa-{TWO}"), 30)
        begun = time.time()
        office("hana", "end", TWO)
        got = at_work.result()
    out = re.search(r"out ([0-9.]+)", got)
    record(step, "every session of somebody who leaves ends", bool(out), f"{float(out[1]) - begun:.1f} s after Hana began" if out else got, bool(signed))
    state = setup(f"print(me.admin('/users?exact=true&username={TWO}')[0]['enabled'])")
    fresh = said(program("noor", f"b = Browser(); b.cookies.clear()\nprint(b.visit('https://people.osa.test:8443/register?who={TWO}')[2])\n"))
    record("Single sign-on", "a question that somebody asks before they are signed in is answered after it, and no other one", fresh.get("who") == TWO, str(fresh)[:200])
    left, now = said(office("noor", "register", TWO)), time.time()
    at = calendar.timegm(time.strptime(left["ended"], "%Y-%m-%dT%H:%M:%SZ")) if left.get("ended") else 0
    record(step, "the record says at what time the contract ended, beside the day", now - 120 < at <= now + 1 and left["end"] == left["ended"][:10], left)
    record(step, "the account is closed in the directory and in the application, within seconds", state == "False" and not held(TWO, "leave"), (state, held(TWO, "leave")), held("ana", "leave"))
    got = office(TWO, "open", "leave")
    record(step, "and signing in again is refused", '"you"' not in got and "Traceback" not in got, got, bool(signed))
    # An application that is cut off while somebody leaves can't confirm it, and its session there is still open. No call to it is refused: each one waits. The rest
    # closes at once, somebody hears of it, and the change stays open until the application is back
    gone, away = "gone" + RUN, "expenses.osa.test"
    network = lambda *a: run("python3", str(Path(__file__).resolve().parents[2] / "base/network.py"), *a)
    hire(gone, "Accountant")
    enrol(gone)
    both = wait(lambda: held(gone, "leave") and held(gone, "expenses"), 40) and gone in office(gone, "open", "expenses")
    network("cut", away)
    try:
        office("hana", "end", gone)
        rest = wait(lambda: not held(gone, "leave") and setup(f"print(me.admin('/users?exact=true&username={gone}')[0]['enabled'])") == "False", 15)
        told = wait(lambda: [a for a in lines("alerts.jsonl") if a.get("who") == gone and "still open" in a["alert"]], 40)
        waits, open_there = said(office("noor", "register", gone)), held(gone, "expenses")
    finally:
        network("mend", away)
    record(step, "an application is cut off while somebody leaves: sign-in and the other application close at once", bool(rest), rest, bool(both))
    record(step, "an alert names the account and the application that hasn't confirmed, and so does the register", bool(told) and told[0]["at"] == ["expenses"] and waits.get("waits for") == ["expenses"] and not waits.get("closed"), (told, waits), bool(open_there))
    done = wait(lambda: said(office("noor", "register", gone)).get("closed"), 40)
    record(step, "the account there closes once the application is reached again", bool(done) and not held(gone, "expenses"), done, bool(open_there))


def reset():
    step = "Replace a lost sign-in method"
    old = L / f"devices/{ONE}"
    lost = L / f"devices/lost-{ONE}"
    run("cp", "-r", str(old), str(lost))
    first = office("dora", "reset", ONE, "number=+44-7700-900123")
    asked = office("dora", "reset", ONE)
    herself = office("dora", "confirm", ONE)
    count = (L / f"phones/{ONE}/messages").read_text().count("your code is")
    record(step, "the caller asks for a code on another number: refused, and it's on record", "goes to the number in the HR record" in first and any(x.get("event") == "reset refused" and x["who"] == ONE for x in lines("people.jsonl")), first)
    said_so = office("paul", "phone")
    record(step, "nothing changes until the manager confirms, and the service desk can't do that part", '"waits for": "paul"' in asked and "may not do this" in herself and f"office confirm {ONE}" in said_so, (asked, herself))
    done = office("paul", "confirm", ONE)
    works = (L / f"phones/{ONE}/messages").read_text().count("your code is") == count + 1
    record(step, "the code comes to the registered number", works and '"done"' in done, done)
    gone = program(f"lost-{ONE}", "b = Browser(); b.cookies.clear()\ntry:\n    st, at, page = b.visit('https://leave.osa.test:8443/')\n    print(st, words(page)[:200])\nexcept Stopped as no:\n    print('refused:', no)\n")
    record(step, "the lost keys open nothing any more", not gone.startswith("200 {") and "Traceback" not in gone, gone, works)
    office_out = office(ONE, "enrol", code_of(ONE))
    record(step, "and new ones do", "your passkey is on this device" in office_out and '"you"' in office(ONE, "open", "leave"), office_out)
    there = {f.name: f.read_text() for f in old.glob("*.json")}
    refused = office(ONE, "enrol", "b0b0")
    again = program(ONE, "b = Browser(); b.cookies.clear()\nprint(b.visit('https://leave.osa.test:8443/')[0], b.asks)\n")   # no cookies, so that the passkey has to do it
    record(step, "a code that is refused leaves the passkeys on the device as they were", "refused" in refused and there == {f.name: f.read_text() for f in old.glob("*.json")} and again.startswith("200 1"), (refused, again), bool(there) and "your passkey is on this device" in office_out)


def review():
    step = "Review access rights"
    got = said(office("paul", "review", "expenses"))
    rows = got.get("rights", [])
    used = [r["last used"] != "never" for r in rows]
    record(step, "the owner sees who may do what, with unused rights at the top", bool(rows) and used == sorted(used) and any(used), rows[:4])
    asked = said(office("ravi", "ask", "expenses-raise", "I travel to the customers", "30"))
    office("paul", "approve", str(asked.get("id")))
    there = any(r["who"] == "ravi" and r["last used"] == "never" for r in said(office("paul", "review", "expenses")).get("rights", []))
    done = office("paul", "remove", "ravi", "expenses-raise")
    after = said(office("paul", "review", "expenses")).get("rights", [])
    record(step, "a right marked for removal is gone", '"removed"' in done and not any(r["who"] == "ravi" for r in after), done, there)
    for app in ("leave", "expenses", "hr", "people"):
        office("paul", "reviewed", app)
    dates = [said(office("paul", "review", app)).get("last review", "never") for app in ("leave", "expenses", "hr", "people")]
    record(step, "each of the four applications has a review from this quarter, with a name on it", all(d.startswith(time.strftime("%Y-%m-%d", time.gmtime())) and d.endswith("by paul") for d in dates), dates)


def kinds():
    step = "Set a source per identity type"
    rows = said(office("noor", "register")).get("identities", [])
    by = {k: sum(r["kind"] == k for r in rows) for k in ("staff", "contractor", "customer", "partner", "workload")}
    bare = [r["who"] for r in rows if any(r[k] in ("nothing", "", None) for k in ("source", "owner", "basis"))]
    record(step, "more than twenty identities of five kinds, each with a source, an owner and a basis in law", len(rows) >= 20 and all(by.values()) and not bare, (by, bare))


def watch():
    step, start = "Report sign-ins and changes", len(lines("alerts.jsonl"))
    begun = time.time()
    done, by = office("idris", "trust", "firm" + RUN, "https://firm.example"), "idris"
    if "403" in done:   # with a lab that asks for a second person, an administrator can't do this alone. The setup's own account can
        done, by = setup(f"me.admin('/identity-provider/instances', 'POST', {{'alias': 'firm{RUN}', 'providerId': 'oidc', 'enabled': False, 'config': {{'authorizationUrl': 'https://firm.example/a', 'tokenUrl': 'https://firm.example/t', 'clientId': 'x'}}}})\nprint('done')"), "the setup"
    found = wait(lambda: [a for a in lines("alerts.jsonl")[start:] if a.get("to") == "IDENTITY_PROVIDER" and a["did"] == "CREATE"], 30)
    record(step, "a new partner raises an alert that names who added it, and Omar has the case", bool(found) and found[0]["by"] == by and found[0]["case"] == "omar", (done[-100:], found, f"{time.time() - begun:.0f} s"))
    office("idris", "distrust", "firm" + RUN) if by == "idris" else setup(f"me.admin('/identity-provider/instances/firm{RUN}', 'DELETE')")
    seen = wait(lambda: [x for x in lines("sign-ins.jsonl") if x["event"] == "LOGIN" and x["who"] == "idris"], 20)
    record(step, "each sign-in is on record, with the person, the application and the address", bool(seen) and all(seen[-1][k] for k in ("app", "source")), seen[-1:] if seen else "")


def rebuild():
    step, copy = "Restore the directory", L / "offline/directory.sql"
    copy.parent.mkdir(mode=0o700, exist_ok=True)
    db = ["docker", "exec", "-i", "osa-sign-in-db-1"]
    held_before = token("ana", "leave")[0]
    copy.write_text(run(*db, "pg_dump", "-U", "keycloak", "keycloak"))
    copy.chmod(0o600)
    run("docker", "pause", "osa-sp-010-people-1")   # what writes to the directory waits until it's back. Or else it opens Ana's account again, and sends her a code that the restore makes worthless
    harm = setup("me.admin('/users/' + me.admin('/users?exact=true&username=ana')[0]['id'], 'DELETE')\nme.admin('/identity-provider/instances', 'POST', {'alias': 'backdoor', 'providerId': 'oidc', 'enabled': True, 'config': {'authorizationUrl': 'https://a.example/a', 'tokenUrl': 'https://a.example/t', 'clientId': 'x', 'clientSecret': 'y', 'issuer': 'https://a.example'}})\nprint('done')\n")
    (L / "devices/ana/cookies").unlink(missing_ok=True)   # a new sign-in, and not a session from before
    broken = '"you"' not in office("ana", "open", "leave")
    start, begun = len(lines("alerts.jsonl")), time.time()
    run("docker", "stop", "osa-sign-in-server-1")
    run(*db, "psql", "-U", "keycloak", "postgres", "-c", "DROP DATABASE keycloak WITH (FORCE)", "-c", "CREATE DATABASE keycloak")
    loaded = run(*db, "psql", "-q", "-v", "ON_ERROR_STOP=1", "-U", "keycloak", "keycloak", stdin=copy.read_text())
    silent = wait(lambda: [a for a in lines("alerts.jsonl")[start:] if "hasn't seen the sign-in service" in a["alert"]], 40)
    run("docker", "start", "osa-sign-in-server-1")
    turn = "import time\nfor _ in range(240):\n    try:\n        me.bearer(); break\n    except (Refused, OSError):\n        time.sleep(0.5)\n" \
           "realm = me.admin('')['id']\nold = [c['id'] for c in me.admin('/components?type=org.keycloak.keys.KeyProvider') if c['providerId'] == 'ecdsa-generated']\n" \
           "me.admin('/components', 'POST', {'name': 'sign-' + str(int(time.time())), 'providerId': 'ecdsa-generated', 'providerType': 'org.keycloak.keys.KeyProvider', 'parentId': realm, 'config': {'priority': [str(int(time.time()))], 'enabled': ['true'], 'active': ['true'], 'ecdsaEllipticCurveKey': ['P-384']}})\n" \
           "for c in old:\n    me.admin(f'/components/{c}', 'DELETE')\nprint('new keys')\n"
    turned = setup(turn)
    run("docker", "unpause", "osa-sp-010-people-1")
    works = wait(lambda: '"you"' in office("ana", "open", "leave"), 40)
    record(step, "the directory comes back from its offline copy, and people sign in with the keys they had", works, (loaded[-160:], turned, f"{time.time() - begun:.0f} s"), harm == "done" and broken)
    record(step, "what the attacker had added is gone", setup("print(me.admin('/identity-provider/instances/backdoor', fine=(404,)))") == "None", "", harm == "done")
    got = wait(lambda: (lambda text: text if "key that isn't in use" in text else None)(bearer("leave", held_before)), 30) or bearer("leave", held_before)
    record(step, "a token signed with the old key is refused", "key that isn't in use" in got, got, held_before.count(".") == 2 and works)
    record("Report sign-ins and changes", "while the sign-in service is down, the watch says that it sees nothing", bool(silent), silent)


if __name__ == "__main__":
    start = time.time()
    for test in (everybody, create, guard, bind, ask, enter, trust, tell, decide, move, leave, reset, review, kinds, watch, rebuild):
        guarded(test)
    run("docker", "unpause", "osa-sp-010-people-1")   # also when the last one stopped halfway
    sys.exit(finish(HERE, STEPS, {"keycloak": "26.8.4", "postgresql": "18", "spire": "1.17.0"}, start))
