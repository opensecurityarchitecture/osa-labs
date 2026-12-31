#!/usr/bin/env python3
"""Tries the sixteen steps of SP-026, each with the test the pattern gives for it. Run it with: lab test"""

import base64
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOP = HERE.parent.parent
sys.path[:0] = [str(TOP / "base")]
from results import LAB, finish, guarded, record  # noqa: E402

STEPS = [
    ("scope", "Map where card data goes", "The yearly review with its diagrams, and card numbers on paper"),
    ("less", "Keep less card data", "The list of who does what at each provider"),
    ("isolate", "Isolate the card systems", ""),
    ("enter", "Enter the card number", "A real browser. The lab's own follows the page's policy the way a browser does"),
    ("send", "Send the payment", ""),
    ("tap", "Tap or insert the card", "A reader that the PCI council approved. The lab's is a program"),
    ("approve", "Request the bank's approval", "A PIN, and a real bank"),
    ("store", "Encrypt the stored card number", ""),
    ("keys", "Keep keys in secure hardware", "A hardware module. The lab's key service is software with the same rules"),
    ("token", "Replace card numbers with tokens", ""),
    ("signin", "Single access route", "The gateway, which SP-037's lab builds"),
    ("work", "Make approved changes", "Changes to the payment programs. SP-008's lab takes those to the shop through a review and a signature"),
    ("log", "Send logs to a separate store", ""),
    ("read", "Investigate unusual activity", "A sign-in at an odd hour, and a person who looks the same day"),
    ("test", "Scan, test and patch", "The scan by an approved vendor, and the fix of a flaw in the payment programs"),
    ("call", "Notify the bank immediately", "A person at a bank, and the card schemes"),
]
NAME = {ident: name for ident, name, _ in STEPS}
L, E = LAB / "sp-026", LAB / "evidence/sp-026"
CARD, OTHER, CODE = "5555555555554444", "4111111111111111", "9876"   # published test numbers, and a code that no time of day looks like
BEGUN, GOT = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), {}


def run(*args, stdin=None, timeout=180):
    try:
        out = subprocess.run(args, input=stdin or "", capture_output=True, text=True, timeout=timeout)
        return (out.stdout + out.stderr).strip()
    except subprocess.TimeoutExpired:
        return "timed out"


def at(who, *cmd, lab=HERE, **more):
    return run("bash", str(TOP / "base/desk.sh"), str(lab), who, *cmd, **more)


def pci(who, *words):
    """The answer of the desk's command, or its words when it was refused."""
    text = at(who, "pci", *words)
    try:
        return json.loads(text)
    except ValueError:
        return {"no": text[-300:]}


def inside(service, code):
    return run("docker", "exec", "-i", f"osa-sp-026-{service}-1", "python", "-B", "-", stdin="import sys\nsys.path.insert(0, '/')\nfrom common import *\n" + code)


def kali(*cmd, zone=None):
    return run(str(TOP / "lab"), "kali", *(["--at", zone] if zone else []), *cmd)


def sql(text):
    return run("docker", "exec", "-i", "osa-sp-026-vault-db-1", "psql", "-U", "postgres", "-At", "vault", stdin=text)


def wait(what, seconds=30):
    until = time.time() + seconds
    while not (got := what()) and time.time() < until:
        time.sleep(1)
    return got


def alert(what, since=BEGUN, **having):
    file = E / "log/alerts.jsonl"
    rows = [json.loads(x) for x in file.read_text().splitlines()] if file.exists() else []
    return next((r for r in rows if r["what"] == what and r["time"] >= since and all(v in str(r.get(k)) for k, v in having.items())), None)


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def buy():
    """Lea buys something in the shop of SP-008. Returns the order's number."""
    shop = TOP / "labs/SP-008"
    if "Your orders" not in at("lea", "visit", "in", lab=shop):
        at("lea", "visit", "join", f"lea{os.urandom(3).hex()}", lab=shop)
    at("lea", "visit", "buy", "1", "2", lab=shop)
    return run("docker", "exec", "-i", "osa-sp-008-store-db-1", "psql", "-U", "postgres", "-At", "shop", stdin="SELECT max(id) FROM purchase")


def begin():
    GOT["order"] = buy()
    GOT["paid"] = pci("lea", "pay", GOT["order"], CARD, "--code", CODE)
    GOT["one"] = next((p for p in reversed(pci("ines", "payments")) if p["for"] == f"order {GOT['order']}"), {})


def scope():
    step, note, other, index = NAME["scope"], LAB / "evidence/sp-008/a-note.txt", LAB / "evidence/sp-008/an-identifier.txt", LAB / "evidence/sp-008/indices"
    note.write_text(f"Customer rang, card {OTHER[:4]} {OTHER[4:8]} {OTHER[8:12]} {OTHER[12:]} 123, call back\n")   # the security code stands right behind it
    other.write_text("id 26528788-9870-5542-a04f-d9c5a0165139\nserial 4457783427263348456\npod 27460 0 2026-12-29 18:31:48\n")   # each has a card's first digits and its check digit: an identifier, a serial number, and a version in front of a date
    index.mkdir()
    (index / "segment").write_bytes(b"\0\1" + OTHER.encode() + b"\0\2" + b"4532015112830366" + b"\0")   # a test card, and digits that meet by chance
    try:
        found = run("bash", str(HERE / "scan.sh"), timeout=600)
    finally:
        note.unlink()
        other.unlink()
        shutil.rmtree(index)
    begun, clean = time.time(), run("bash", str(HERE / "scan.sh"), timeout=600)
    record(step, "no card number in any lab's databases, logs, backups or program output, after a payment with one", clean == "no card numbers found", f"{clean[-400:]} ({time.time() - begun:.0f} s)", "a-note.txt" in found and '"1111"' in found)
    record(step, "an identifier, a serial number or a row of numbers that looks like a card number isn't taken for one", "an-identifier.txt" not in found and '"0366"' not in found, found[-300:], '"1111"' in found and "indices/segment" in found)


def less():
    step = NAME["less"]
    texts = {"the vault's database": run("docker", "exec", "osa-sp-026-vault-db-1", "pg_dump", "-U", "postgres", "vault"), "the payments": (L / "state/payments.json").read_text(),
             **{str(f.relative_to(E)): f.read_text() for f in E.rglob("*.jsonl")}, **{s: run("docker", "logs", f"osa-sp-026-{s}-1") for s in ("checkout", "card-payments", "vault", "bank", "card-log")}}
    record(step, "the security code is nowhere after the payment", not [k for k, t in texts.items() if CODE in t], [k for k, t in texts.items() if CODE in t] or f"{len(texts)} stores read", CARD[-4:] in texts["the payments"])
    made = inside("card-payments", f"for keep in (1, 86400): print(program_call('https://vault.osa.test:8443/cards', 'POST', {{'number': '{OTHER}', 'keep seconds': keep}})['token'])").split()
    here = lambda token: sql(f"SELECT count(*) FROM card WHERE token = '{token}'") == "1"   # noqa: E731
    gone = wait(lambda: not here(made[0]), 25)
    record(step, "a number past its date is gone, and one that is due tomorrow stays", len(made) == 2 and gone and here(made[1]), made, bool(made and made[0].startswith("tok_")))


def isolate():
    step = NAME["isolate"]
    tried = {f"{zone} to {host}:{port}": kali("curl", "-sk", "-m", "3", "-o", "/dev/null", "-w", "%{http_code} %{exitcode}", f"https://{host}.osa.test:{port}/", zone=zone)[-6:]
             for zone in ("outside", "dmz", "users", "apps") for host, port in (("card-payments", 8443), ("vault", 8443), ("vault-db", 5432))}
    allowed = inside("checkout", f"print(program_call('https://card-payments.osa.test:8443/orders/{GOT['order']}'))")
    record(step, "an unknown machine in four zones reaches no card system", all(v.endswith((" 28", " 7")) for v in tried.values()), tried, "pence" in allowed)
    reach = run(str(TOP / "lab"), "reach", timeout=600)
    record(step, "every open port of the network is on the register", "The network is what the register says." in reach, reach[-300:])


def enter():
    step, page, start = NAME["enter"], L / "page/pay.html", now()
    before = page.read_text()
    try:
        page.write_text(before.replace("</body>", '<script>document.title = "changed"</script>\n</body>'))
        browser = pci("lea", "pay", buy(), CARD)
        seen = wait(lambda: alert("payment page changed", start), 40)
    finally:
        page.write_text(before)
    record(step, "the policy keeps an added script from running, and the approved one runs", browser.get("scripts that ran") == ["/pay.js"] and browser.get("scripts the browser refused"), browser, "Paid" in str(browser.get("answer")))
    record(step, "the page watch raises an alert", seen, seen, (json.loads((HERE / "page/inventory.json").read_text())["pay.js"]["sha384"]) in before)
    added = kali("curl", "-sk", "https://checkout.osa.test:8443/pay/0", "-D", "-")
    record(step, "the policy names scripts by digest and allows nothing else", "script-src 'sha384-" in added and "unsafe" not in added and "default-src 'none'" in added, added[:300])


def send():
    step = NAME["send"]
    old = kali("curl", "-sk", "--tlsv1.1", "--tls-max", "1.1", "--ciphers", "ALL:@SECLEVEL=0", "https://checkout.osa.test:8443/pay/0", "-w", "%{http_code} %{errormsg}")
    new = kali("curl", "-sk", "--tlsv1.2", "https://checkout.osa.test:8443/pay/0", "-o", "/dev/null", "-w", "%{http_code}")
    record(step, "TLS 1.1 is refused", "protocol version" in old, old, new == "200")
    order = buy()
    less_ = pci("lea", "pay", order, CARD, "--pence", "1")
    right = pci("lea", "pay", order, CARD)
    record(step, "an altered amount is refused, and the shop's own passes", "isn't the order's" in str(less_), less_, "Paid" in str(right))
    record(step, "the altered amount is an alert", wait(lambda: alert("altered amount", order=order)), alert("altered amount"))
    twice = pci("lea", "pay", order, CARD)
    record(step, "nobody pays for the same order twice", "paid already" in str(twice), twice, "Paid" in str(right))


def tap():
    step = NAME["tap"]
    good = pci("paul", "tap", "480", OTHER)
    till = (E / "till/till.jsonl").read_text()
    saw = [json.loads(line)["saw"] for line in till.splitlines()]
    bare = OTHER not in till and set().union(*saw) <= {"pence", "serial", "sale", "count", "sealed", "signature"} and not any(OTHER.encode() in base64.b64decode(s.get("sealed", "")) for s in saw)   # sales are numbered by the clock, so 1111 may stand in one
    record(step, "the till sees the amount and nothing of the card", good.get("approved") and '"sealed"' in till and bare, good, '"pence": 480' in till)
    start = now()
    strange = pci("paul", "tap", "480", OTHER, "--serial", "T-9999")
    record(step, "a terminal that isn't on the register is refused, and that is an alert", "on the register, or somebody" in str(strange) and wait(lambda: alert("unknown card terminal", start, serial="T-9999")), strange, good.get("approved"))
    again = f"""
import json
last = [json.loads(line)["saw"] for line in open("/evidence/till.jsonl") if '"T-1001"' in line][-1]
for change in ({{}}, {{"pence": 1, "count": last["count"] + 1}}):
    try:
        print(program_call("https://card-payments.osa.test:8443/taps", "POST", last | change))
    except No as no:
        print(no.code)
"""
    got = inside("counter", again).split()
    record(step, "the same message again is refused, and so is one with another amount", got == ["409", "403"], got, good.get("approved"))


def approve():
    step = NAME["approve"]
    record(step, "the bank approves, and the payment has a token and the last four digits", "Paid" in str(GOT["paid"]) and GOT["one"].get("token", "").startswith("tok_") and GOT["one"].get("last4") == CARD[-4:], GOT["one"])
    no = pci("lea", "pay", buy(), CARD, "--code", "999")
    refused = next((p for p in reversed(pci("ines", "payments")) if not p["approved"]), {})
    record(step, "when the bank says no, nothing of the card is kept", "The bank said no" in str(no) and refused and refused["token"] is None, refused, "Paid" in str(GOT["paid"]))
    stranger = kali("curl", "-sk", "-m", "8", "https://bank.osa.test:8443/authorise", "-d", "{}", "-w", "%{http_code} %{errormsg}")
    record(step, "the bank answers nobody without a certificate of its own", stranger.startswith("000"), stranger, GOT["one"].get("approved"))


def store():
    step, token = NAME["store"], GOT["one"]["token"]
    rows = sql("SELECT sealed, last4 FROM card")
    record(step, "a database account reads ciphertext and the last four digits", rows and all(r.startswith("vault:v") for r in rows.splitlines()) and CARD not in rows, rows[:160], f"|{CARD[-4:]}" in rows)
    other = sql(f"SELECT token FROM card WHERE token <> '{token}' LIMIT 1")
    ask = f"\ntry:\n    print(program_call('https://vault.osa.test:8443/numbers', 'POST', {{'token': '{other}', 'why': 'a test'}})['number'][-4:])\nexcept No as no:\n    print('refused', no.code)"
    right = inside("card-payments", ask)
    kept = sql(f"SELECT sealed FROM card WHERE token = '{other}'")
    sql(f"UPDATE card SET sealed = (SELECT sealed FROM card WHERE token = '{token}') WHERE token = '{other}'")
    wrong = inside("card-payments", ask)
    sql(f"UPDATE card SET sealed = '{kept}' WHERE token = '{other}'")
    record(step, "a number that somebody moved to another token can't be opened", wrong.startswith("refused"), wrong, right.isdecimal())


def keys():
    step, work = NAME["keys"], ["bash", str(TOP / "services/keys/together.sh"), str(HERE / "export.py"), str(HERE / "plane")]
    alone, both = run(*work, "nia"), run(*work)
    got = json.loads(both.splitlines()[-1]) if both.endswith("}") else {}
    record(step, "one custodian alone gets nowhere", '"by"' not in alone, alone, bool(got))
    record(step, "two custodians together can't take the key out either", "refused" in got.get("export", {}) and "refused" in got.get("backup", {}), got, "replaced" in got)
    back = pci("ines", "refund", GOT["one"]["payment"])
    record(step, "two custodians replace the key, and a number from before still opens", got.get("replaced", [0, 0])[1] == got.get("replaced", [0, 0])[0] + 1 and back.get("refunded"), back)
    new = pci("lea", "pay", buy(), CARD)
    sealed = sql("SELECT sealed FROM card ORDER BY added DESC LIMIT 1")
    record(step, "the next number is under the new key", sealed.startswith(f"vault:v{got.get('replaced', [0, 0])[1]}:"), sealed[:30], "Paid" in str(new))


def token():
    step, people, start = NAME["token"], LAB / "keys-service/people", now()
    ask = f"import sys\nsys.path.insert(0, '/')\nfrom common import *\ntry:\n    print(program_call('https://vault.osa.test:8443/numbers', 'POST', {{'token': '{GOT['one']['token']}', 'why': 'curious'}}, pair=('/me.pem', '/me-key.pem')))\nexcept No as no:\n    print(no.code, no.why)"
    got = run("docker", "run", "--rm", "-i", "--network", "osa-cards", "-u", f"{os.environ['LAB_UID']}:{os.environ['LAB_GID']}", "-v", f"{LAB}/network/hosts:/etc/hosts:ro", "-v", f"{L}/lab:/lab:ro",
              "-v", f"{people}/omar.pem:/me.pem:ro", "-v", f"{people}/omar-key.pem:/me-key.pem:ro", "osa-cards:lab", "python", "-B", "-", stdin=ask)
    many = inside("card-payments", f"""
codes = []
for _ in range(12):
    try:
        codes.append(len(program_call('https://vault.osa.test:8443/numbers', 'POST', {{'token': '{GOT['one']['token']}', 'why': 'a test of the limit'}})['number']))
    except No as no:
        codes.append(no.code)
print(codes)
""")
    record(step, "a caller that isn't on the list gets no number, and that is an alert", got.startswith("403") and wait(lambda: alert("card number refused", start, who="omar")), got, "16" in many)
    record(step, "a caller on the list gets ten a minute, and then none", "429" in many and wait(lambda: alert("too many card numbers asked", start)), many, "16" in many)


def log():
    step, start = NAME["log"], now()
    record(step, "a payment is in the store that keeps records for twelve months", wait(lambda: [r for r in pci("omar", "log", "find", GOT["one"]["payment"] + '"') if "in" in r], 20), GOT["one"]["payment"])
    old = pci("omar", "log", "find", "eleven months ago")
    record(step, "a record from eleven months ago is found", isinstance(old, list) and old and old[0]["time"] < f"{int(BEGUN[:4])}-{BEGUN[5:]}" and time.time() - time.mktime(time.strptime(old[0]["time"], "%Y-%m-%dT%H:%M:%SZ")) > 330 * 86400, old)
    tried = run("docker", "run", "--rm", "-i", "--network", "osa-security", "-u", f"{os.environ['LAB_UID']}:{os.environ['LAB_GID']}", "-v", f"{LAB}/network/hosts:/etc/hosts:ro", "-v", f"{L}/lab:/lab:ro",
                "-v", f"{L}/archive/accounts.json:/keys.json:ro", "osa-cards:lab", "python", "-B", "-", stdin="""
import json, re, sys
sys.path.insert(0, "/")
from s3 import Archive
keeper = Archive("keeper", json.load(open("/keys.json"))["keeper"])
name = keeper.names()[-1]
version = re.findall(r"<Key>" + re.escape(name) + r"</Key>.*?<VersionId>([^<]+)</VersionId>", keeper.call("GET", "/card-log", {"versions": "", "prefix": name})[1].decode(), re.S)[0]
print(keeper.call("DELETE", f"/card-log/{name}", {"versionId": version})[0], keeper.call("GET", f"/card-log/{name}", {"versionId": version})[0])
""")
    record(step, "the store's own administrator can't delete a record, and the try is an alert", tried == "403 200" and wait(lambda: alert("somebody tried to remove a card log record", start)), tried, bool(old))
    held = inside("card-payments", f"try:\n    print(program_call('https://card-log.osa.test:8443/records', 'POST', {{'what': 'a careless record', 'card': '{OTHER}'}}))\nexcept No as no:\n    print(no.code)")
    record(step, "the log refuses a record with a card number in it", held == "400" and alert("a record held a card number", start), held, bool(old))


def read():
    step, got = NAME["read"], pci("omar", "alerts")
    kinds = {a["what"] for a in got if a["time"] >= BEGUN} if isinstance(got, list) else set()
    record(step, "Omar's desk has the alerts of this run, and none with a card number", len(kinds) >= 6 and CARD not in str(got) and OTHER not in str(got), sorted(kinds))


def test():
    step = NAME["test"]
    ports = kali("nmap", "-Pn", "-p", "1-10000", "--min-rate", "2000", "--open", "-oG", "-", "checkout.osa.test")
    record(step, "a scan from outside finds one open port on the payment page", re.findall(r"(\d+)/open", ports) == ["8443"], ports[-300:])


def call():
    step = NAME["call"]
    got = pci("ines", "breach", "an exercise: card numbers may be out")
    record(step, "the bank's emergency number answers, and the call is timed", got.get("case") and got["seconds"] < 10, got)
    record(step, "the bank has the call on its own record", got.get("case") and got["case"] in (E / "bank/bank.jsonl").read_text(), got.get("case"))


if __name__ == "__main__":
    begun = time.time()
    guarded(begin)
    for part in (less, isolate, enter, send, tap, approve, store, keys, token, log, read, test, call, scope):   # the scan comes last, when every store has seen a card go by
        guarded(part)
    versions = {"postgresql": sql("SHOW server_version").split()[0], "openbao": "2.7.4", "versity s3 gateway": "1.12.0"}
    sys.exit(finish(HERE, STEPS, versions, begun))
