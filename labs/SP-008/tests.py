#!/usr/bin/env python3
"""Tries the sixteen steps of SP-008, each with the test the pattern gives for it. Run it with: lab test"""

import json
import os
import re
import secrets
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOP = HERE.parent.parent
sys.path[:0] = [str(TOP / "base")]
from results import LAB, finish, guarded, record  # noqa: E402

STEPS = [
    ("think", "Model the threats", ""),
    ("ship", "Release a tested build", "A scanner for the source. Four rules and fourteen tests stand in for it"),
    ("bare", "Run on a hardened server", "A CIS Benchmark of a real server. The lab's are containers"),
    ("arrive", "Send a request", "A web application firewall with the OWASP Core Rule Set"),
    ("pass", "Forward accepted requests", ""),
    ("signin", "Verify the sign-in", "A passkey. The lab uses a password with a code from an app"),
    ("session", "Start a session", ""),
    ("check", "Check every request", ""),
    ("query", "Query the database", ""),
    ("upload", "Store uploads separately", "A malware scanner. The shop knows the test file by its text"),
    ("answer", "Return the page", "A real browser that shows it runs nothing"),
    ("log", "Send logs and alerts", ""),
    ("attack", "Run a penetration test", "A yearly test by people. The lab runs the tools and writes a dated report"),
    ("fix", "Fix serious flaws within hours", ""),
    ("rebuild", "Rebuild from a clean image", ""),
    ("keys", "Replace every exposed key", "The certificates of the edge and the shop"),
]
NAME = {ident: name for ident, name, _ in STEPS}
L, E = LAB / "sp-008", LAB / "evidence/sp-008"
SHOP = "https://store.osa.test:8443"
WSTG = {}   # what the tools of the penetration test found, by the guide's own numbers
HOSTILE = ["'", "\"", "';--", "' OR '1'='1", "1; DROP TABLE customer", "' UNION SELECT name, 1 FROM customer--", "%00", "${7*7}", "{{7*7}}", "../../etc/passwd", "\\"]


def run(*args, stdin=None, timeout=120):
    try:
        out = subprocess.run(args, input=stdin or "", capture_output=True, text=True, timeout=timeout)
        return (out.stdout + out.stderr).strip()
    except subprocess.TimeoutExpired:
        return "timed out"


def at(who, *cmd, **more):
    return run("bash", str(TOP / "base/desk.sh"), str(HERE), who, *cmd, **more)


def visit(who, *words, **more):
    return at(who, "visit", *words, **more)


def raw(who, method, path, *fields):
    """One request as it is. Returns the code, the headers and the page."""
    got = json.loads(visit(who, "raw", method, path, *fields))
    return got["code"], got["headers"], got["body"]


def kali(*cmd, at_zone=None, **more):
    return run(str(TOP / "lab"), "kali", *(["--at", at_zone] if at_zone else []), *cmd, **more)


def inside(service, *cmd, **more):
    return run("docker", "exec", f"osa-sp-008-{service}-1", *cmd, **more)


def sql(text):
    return run("docker", "exec", "-i", "osa-sp-008-store-db-1", "psql", "-U", "postgres", "-At", "shop", stdin=text)


def lines(name):
    path = E / "events" / name
    return [json.loads(x) for x in path.read_text().splitlines() if x] if path.exists() else []


def wait(ready, seconds=30):
    until = time.time() + seconds
    while time.time() < until:
        if got := ready():
            return got
        time.sleep(0.5)
    return ready()


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def join(who):
    name = who + secrets.token_hex(3)
    said = visit(who, "join", name)
    if "Your orders" not in said:
        raise RuntimeError(f"{who} can't become a customer: {said[:200]}")
    return name


def device(who):
    return json.loads((L / f"devices/{who}/shop.json").read_text())


def running():
    return json.loads((L / "release/now.json").read_text())


def open_all():
    """Opens every path that a rule at the edge closes. An exercise, or a run that ended early, may have left one."""
    for rule in re.findall(r'"rule": "(\d+)"', at("mei", "site", "rules")):
        at("mei", "site", "open", rule)


def propose(idea):
    said = at("ana", "site", "propose", idea)
    if "is waiting" not in said:
        raise RuntimeError(said)
    return re.search(r"change (\d+)", said)[1]


BUILDS = {}


def think():
    step, now_runs = NAME["think"], running()
    folder = L / "release/versions" / now_runs["folder"]
    model = json.loads((folder / "threat-model.json").read_text())
    routes = set(re.findall(r'^    \("(\w+)", r?"([^"]+)"\): \(', (folder / "shopfront.py").read_text(), re.M))
    named = {tuple(r.split(" ", 1)) for t in model["threats"] for r in t["routes"]}
    record(step, "the release that runs has a threat model that names every route", routes and routes == named, f"{len(routes)} routes, {sorted(routes ^ named)}")
    late = [t["id"] for t in model["threats"] if not (t["decision"] and t["by"]) or t["date"] > now_runs["at"][:10]]
    record(step, "each threat has a decision, a name and a date before the release", not late, late)
    BUILDS["new-page"] = propose("new-page")
    for idea in ("flawed-library", "trust-the-number", "join-the-text", "plain-comments", "keep-the-session", "price-in-the-form"):
        if idea == "flawed-library":
            at("ana", "release", "fetch", "greeting", "1.4.0")
        BUILDS[idea] = propose(idea)
    said = at("noor", "site", "build", BUILDS["new-page"], timeout=240)
    record(step, "a new page without an entry in the threat model fails the build", said.startswith("failure") and "says nothing about POST /gifts" in said, said)


def ship():
    step = NAME["ship"]
    said = at("ana", "site", "build", BUILDS["flawed-library"], timeout=300)
    record(step, "a library with a known flaw fails the build, which names it", said.startswith("failure") and "greeting 1.4.0 has a known flaw" in said, said)
    for idea, why, what in (("trust-the-number", "test_nobody_reads_another_customers_order", "an order shown by its number alone"), ("join-the-text", "builds a query from text", "a query built from text"),
                            ("plain-comments", "test_hostile_text_stays_text", "a comment shown as it came"), ("keep-the-session", "test_a_session_is_new_each_time_and_ends", "a sign-out that leaves the session"),
                            ("price-in-the-form", "test_the_price_comes_from_the_shop", "a price taken from the form")):
        said = at("ana", "site", "build", BUILDS[idea], timeout=300)
        record(step, f"the build refuses {what}", said.startswith("failure") and why in said, said)
    said = at("ravi", "release", "review", BUILDS["trust-the-number"], timeout=150)
    record(step, "a change whose build failed stays out, whoever approves it", "stays out" in said, said)
    version = running()["release"]
    listed = at("ana", "release", "list")
    record(step, "the release that runs is signed, and has a parts list", re.search(rf"^{re.escape(version)} +signed", listed, re.M), listed)
    said = at("ana", "release", "run", "9.9")
    record(step, "a release that the signer never made doesn't go live", "refused" in said and running()["release"] == version, said)


def bare():
    step = NAME["bare"]
    for service in ("edge", "shopfront"):
        about = json.loads(run("docker", "inspect", f"osa-sp-008-{service}-1"))[0]
        host, user = about["HostConfig"], about["Config"]["User"]
        good = not user.startswith("0") and user and host["ReadonlyRootfs"] and host["CapDrop"] == ["ALL"] and not host["Privileged"] and not host["PortBindings"]
        record(step, f"the {service} runs without root, without rights and on a disk it can't change", good, f"{user} {host['ReadonlyRootfs']} {host['CapDrop']}")
    ports = {}
    for service in ("edge", "shopfront"):
        table = inside(service, "cat", "/proc/net/tcp", "/proc/net/tcp6")
        ports[service] = sorted({int(a.rsplit(":", 1)[1], 16) for a, state in re.findall(r"^\s*\d+: (\S+) \S+ (\w\w) ", table, re.M) if state == "0A" and not a.startswith("0B00007F")})
    record(step, "nothing listens but the shop's own ports", ports == {"edge": [8443], "shopfront": [8443, 8444]}, ports)
    written = inside("shopfront", "touch", "/release/now.json")
    record(step, "the shop can't change its own code", "ead-only" in written, written, not inside("shopfront", "touch", "/tmp/x"))
    join("lea")
    run("docker", "stop", "-t", "2", "osa-sp-008-pictures-1")
    got = visit("lea", "picture", "/visit.py"), send_picture("lea", PNG)
    run("docker", "start", "osa-sp-008-pictures-1")
    record(step, "when a part behind the shop fails, the visitor gets a number and no detail", "Tell us this number" in got[1] and not re.search("Traceback|Error|osa.test|urllib", got[1]), got[1], "PNG and JPEG" in got[0])
    wait(lambda: "picture at" in send_picture("lea", PNG))
    head = raw("lea", "GET", "/")[1]
    record(step, "the answers don't say which versions run", not re.search(r"\d", head.get("Server", "")) and "X-Powered-By" not in head, head.get("Server"))


def arrive():
    step = NAME["arrive"]
    def tls(version):
        return kali("curl", "-sSk", "-o", "/dev/null", "-w", "%{http_code}", "--tlsv1.1", "--tls-max", version, "--ciphers", "ALL:@SECLEVEL=0", SHOP + "/")
    old, good = tls("1.1"), tls("1.2")
    record(step, "TLS 1.1 is refused", "alert protocol version" in old and "200" not in old, old, good == "200")   # the alert comes from the edge, so it's the edge that refuses
    codes = kali("sh", "-c", f"seq 200 | xargs -P 40 -I@ curl -sk -o /dev/null -w '%{{http_code}}\\n' {SHOP}/ | sort | uniq -c")
    count = {code: int(n) for n, code in re.findall(r"(\d+) (\d{3})", codes)}
    record(step, "a burst from one client gets an answer up to the limit, and 429 above it", count.get("200", 0) >= 20 and count.get("429", 0) >= 20, count)
    time.sleep(3)
    record(step, "seconds later the same client is served again", (code := kali("curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}", SHOP + "/")) == "200", code)
    other = kali("curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}", "-H", "Host: something.else", SHOP + "/")
    record(step, "a request for another name ends at the edge", other == "421", other)
    large = kali("sh", "-c", f"head -c 2000000 /dev/zero | curl -sk -o /dev/null -w '%{{http_code}}' --data-binary @- {SHOP}/comments")
    record(step, "a request that is too large ends at the edge", large == "413", large)


PROBE = """
import http.client, ssl, sys
c = ssl.create_default_context(cafile="/lab/ca.pem")
if sys.argv[1] != "none": c.load_cert_chain(f"/k/{sys.argv[1]}.pem", f"/k/{sys.argv[1]}-key.pem")
try:
    h = http.client.HTTPSConnection("shopfront.osa.test", 8443, context=c, timeout=5); h.request("GET", "/"); print(h.getresponse().status)
except Exception as e: print("refused:", type(e).__name__, str(e)[:90])
"""


def passes():
    step, since = NAME["pass"], now()
    def origin(who, folder):   # from the edge's own place on the network, so the firewall lets it through and the shop itself has to decide
        return run("docker", "run", "--rm", "-i", "--network", "container:osa-sp-008-edge-1", "-u", f"{os.environ['LAB_UID']}:{os.environ['LAB_GID']}", "-v", f"{L}/lab:/lab:ro", "-v", f"{folder}:/k:ro",
                   "osa-shop:lab", "python", "-", who, stdin=PROBE)
    edge = origin("edge", L / "keys/edge")
    record(step, "without a certificate the shop doesn't answer", (got := origin("none", L / "keys/edge")).startswith("refused"), got, edge == "200")
    record(step, "a person's certificate from the same authority isn't enough", (got := origin("mei", LAB / "keys-service/people")) == "403", got, edge == "200")
    got = kali("curl", "-sk", "-m", "4", "-o", "/dev/null", "-w", "%{http_code}", "https://shopfront.osa.test:8443/", at_zone="dmz")
    works = kali("curl", "-sk", "-m", "4", "-o", "/dev/null", "-w", "%{http_code}", SHOP + "/", at_zone="dmz")
    record(step, "another machine in the DMZ doesn't reach the shop at all", got == "000", got, works == "200")
    said = wait(lambda: [a for a in lines("alerts.jsonl") if a["time"] >= since and a["title"] == "Somebody went round the edge"])
    record(step, "going round the edge raises an alert", said, said)
    status = at("mei", "site", "status")
    record(step, "the administration page answers Mei, and nobody else", '"release"' in status and at("ana", "site", "status") != status, status)


def signin():
    step = NAME["signin"]
    name = "lea" + secrets.token_hex(3)
    code, _, page = raw("lea", "POST", "/sign-up", f"name={name}", "password=correcthorsebatterystaple")
    record(step, "a password from a list of leaked ones is refused", code == 400 and "leaked" in page, f"{code} {page[-200:]}")
    record(step, "a short one is refused", (code := raw("lea", "POST", "/sign-up", f"name={name}", "password=tea4two")[0]) == 400, code)
    name = join("lea")
    phone = device("lea")
    code = raw("lea", "POST", "/sign-in", f"name={name}", f"password={phone['password']}", "code=000000", "--cookie", "x=y")[0]
    record(step, "the right password without the code opens nothing", code == 403, code)
    tries, waits = [], 0
    while len(tries) < 10 or waits < 8 and len(tries) < 40:
        tries.append(raw("lea", "POST", "/sign-in", f"name={name}", "password=a wrong long phrase", "code=000000", "--cookie", "x=y")[0])
        waits = int(sql(f"SELECT wait_until - extract(epoch FROM now())::int FROM customer WHERE name = '{name}'") or 0)
    said = visit("lea", "in")
    record(step, "after a run of wrong tries the right password has to wait too", set(tries) == {403} and waits > 0 and "too soon" in said, f"{tries} {waits} s, {said[:120]}")
    time.sleep(max(0, waits) + 1)
    said = wait(lambda: (got := visit("lea", "in")) and "Your orders" in got and got, 60)
    record(step, "once the wait is over it works again", said, said)
    stored = sql(f"SELECT password FROM customer WHERE name = '{name}'")
    record(step, "the database has no password, only a slow hash with a salt of its own", phone["password"] not in stored and len(stored) == 64, stored[:12])


def session():
    step = NAME["session"]
    join("lea")
    first = device("lea")["cookie"]
    head = raw("lea", "POST", "/sign-out", "--cookie", first)[1]["Set-Cookie"]
    visit("lea", "in")
    second = device("lea")["cookie"]
    code, _, _ = raw("lea", "GET", "/orders", "--cookie", first)
    works = raw("lea", "GET", "/orders", "--cookie", second)[0]
    record(step, "after signing out, the old cookie opens nothing", code == 403, code, works == 200)
    ids = [c.split("=", 1)[1] for c in (first, second)]
    record(step, "each sign-in gives a new random id of 256 bits", ids[0] != ids[1] and all(len(i) == 43 for i in ids), [len(i) for i in ids])
    record(step, "the cookie is for this host alone, over TLS, and out of a script's reach", all(w in head for w in ("__Host-session=", "Secure", "HttpOnly", "SameSite=Lax", "Path=/")) and "Domain" not in head, head)
    record(step, "the database keeps a keyed hash of the id, so a copy of it opens no session", sql(f"SELECT count(*) FROM session WHERE id IN ('{ids[0]}', '{ids[1]}')") == "0", "", sql("SELECT count(*) > 0 FROM session") == "t")


def check():
    step = NAME["check"]
    join("lea")
    visit("lea", "buy", "1", "2")
    number = re.search(r"(\d+): 2 tea 4.80", visit("lea", "orders"))[1]
    join("kit")
    def page(path):
        code, _, text = raw("kit", "GET", path)
        return code, re.sub(r'nonce="[^"]*"', "", text)
    theirs, none = page(f"/orders/{number}"), page("/orders/999999999")
    mine = raw("lea", "GET", f"/orders/{number}")
    record(step, "Kit asks for Lea's order and is refused", theirs[0] == 404 and "tea" not in theirs[1], theirs[0], mine[0] == 200 and "tea" in mine[2])
    record(step, "the answer is the same as for an order that nobody has", theirs == none, f"{theirs} {none}")
    WSTG["WSTG-ATHZ-04"] = ("Another customer's order by its number", theirs == none)
    codes = {path: raw("kit", "GET", path, "--cookie", "x=y")[0] for path in ("/orders", f"/orders/{number}", "/admin", "/.git/config", "/orders/1/edit")}
    record(step, "without a session nothing of a customer's opens, and an unknown path has no page", list(codes.values()) == [403, 403, 404, 404, 404], codes)
    codes = [raw("kit", "POST", "/orders", "product=1", f"many={many}")[0] for many in ("0", "-1", "21", "1e3", "99999999999999999999")]
    record(step, "a number out of its range is refused", codes == [400] * 5, codes)
    code = kali("curl", "-sk", "-o", "/dev/null", "-w", "%{http_code}", "-H", "Origin: https://evil.test", "-H", f"Cookie: {device('kit')['cookie']}", "-d", "said=hello", SHOP + "/comments")
    works = raw("kit", "POST", "/comments", "said=hello")[0]
    record(step, "a form on another site can't act for a customer", code == "403", code, works == 303)


def query():
    step, bad = NAME["query"], []
    name = join("kit")
    for text in HOSTILE:
        time.sleep(0.3)
        for method, path, *fields in (("GET", "/search?q=" + text.replace("%", "%25").replace(" ", "%20").replace("#", "%23").replace("\\", "%5C").replace('"', "%22").replace("{", "%7B").replace("}", "%7D")),
                                      ("POST", "/comments", f"said={text}"), ("POST", "/orders", f"product={text}"), ("POST", "/sign-in", f"name={text}", f"password={text}", f"code={text}")):
            code, _, page = raw("kit", method, path, *fields)
            if code >= 500 or re.search("syntax|postgres|pg8000|SQL", page) or (path.startswith("/search") and "2.40" in page):
                bad.append((path, text, code))
        if not sql("SELECT count(*) FROM customer").isdigit():
            bad.append(("the table is gone", text))
    record(step, f"{len(HOSTILE)} hostile texts in every input cause no database error and show no rows", not bad, bad, "tea" in visit("kit", "search", "te"))
    code = raw("kit", "GET", "/search?q=tea%00")[0]
    record(step, "a character that the database can't store is refused before it gets there", code == 400, code)
    def sqlmap(address):
        return kali("sqlmap", "-u", address + "/search?q=tea", "--batch", "--delay", "0.1", "--level", "2", "--technique", "BEU", "--flush-session", timeout=400)
    copy = run("docker", "run", "--rm", "-d", "--init", "--network", "osa-outside", "--read-only", "--cap-drop", "ALL", "-u", "10001", "-v", f"{HERE}/seed/shopfront:/seed:ro", "-v", f"{HERE}/ideas:/ideas:ro",
               "-v", f"{HERE}/flawed.py:/flawed.py:ro", "osa-shop:lab", "python", "-B", "/flawed.py")
    at_ip = run("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", copy)
    try:
        flawed = sqlmap(f"http://{at_ip}:8080")
    finally:
        run("docker", "rm", "-f", copy)
    open_, said = "tea" in visit("kit", "search", "tea"), sqlmap(SHOP)
    clean = "do not appear to be injectable" in said and not re.search(r"\b(403|429) \(", said)
    record(step, "sqlmap finds nothing in the search, and finds the hole in a copy of the shop that has one", clean, said[-300:], open_ and "identified the following injection point" in flawed)
    WSTG["WSTG-INPV-05"] = ("SQL injection, by hand in every input and with sqlmap in the search", not bad and open_ and clean)
    tries = {text: inside("shopfront", "python", "-B", "/house.py", "try", text) for text in ("DROP TABLE comment", "ALTER TABLE customer ADD COLUMN x text", "CREATE TABLE x (y int)", "UPDATE product SET price = 1", "SELECT * FROM pg_authid")}
    works = inside("shopfront", "python", "-B", "/house.py", "try", "SELECT count(*) FROM product")
    record(step, "the shop's own account can't change a table, a price or an account", all(t.startswith("refused:") for t in tries.values()), tries, "done: [[4]]" in works)
    who = sql("SELECT count(*), max(extract(epoch FROM rolvaliduntil - now())) <= 305 FROM pg_roles r JOIN pg_auth_members m ON m.member = r.oid WHERE m.roleid = 'shop_app'::regrole AND r.rolcanlogin AND r.rolname <> 'keys' AND r.rolvaliduntil IS NOT NULL")
    links = []
    while not links or (links[-1].startswith("0|") and len(links) < 6):   # the shop may be changing its account just now, and has no line open for a moment
        visit("kit", "search", "tea")
        links.append(sql("SELECT count(*), bool_and(ssl) FROM pg_stat_ssl JOIN pg_stat_activity USING (pid) WHERE usename LIKE 'v-%'"))
    record(step, "each account ends after five minutes, and the connection is encrypted", who.endswith("|t") and links[-1].endswith("|t") and not any(one.endswith("|f") for one in links), (who, links))
    return name


PNG = "iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAAAAABX3VL4AAAAC0lEQVR4nGNgAAEAAAYAAf6MZ8gAAAAASUVORK5CYII="   # two by two pixels


def send_picture(who, data, name="holiday.png"):
    return at(who, "sh", "-c", f"echo {data} | base64 -d > '/tmp/{name}' && visit picture '/tmp/{name}'")


def upload():
    step, since = NAME["upload"], now()
    join("kit")
    good = send_picture("kit", PNG)
    script = send_picture("kit", "IyEvYmluL3NoCmlkCg==")
    record(step, "a script with a picture's name is refused", script.startswith("400") and "PNG and JPEG" in script, script, "picture at" in good)
    tail = at("kit", "sh", "-c", f"(echo {PNG} | base64 -d; echo '<script>alert(1)</script>') > /tmp/a.png; visit picture /tmp/a.png")
    record(step, "so is a picture with a script tied on behind", tail.startswith("400"), tail)
    test = at("kit", "sh", "-c", f"(echo {PNG} | base64 -d | head -c 33; printf 'EICAR-STANDARD-%s' 'ANTIVIRUS-TEST-FILE'; echo {PNG} | base64 -d | tail -c 12) > /tmp/b.png; visit picture /tmp/b.png")
    record(step, "and a file with the test text that every malware scanner knows", test.startswith("400"), test)
    path = re.search(r"picture at (/pictures/[0-9a-f]{32}\.png)", good)
    file = L / "pictures" / path[1].rsplit("/", 1)[1]
    mode = oct(file.stat().st_mode)[-3:]
    record(step, "the store keeps it under a new name, on another machine, and as a file that can't be started", mode == "440" and file.name not in inside("shopfront", "ls", "-R", "/release"), mode)
    code, head, _ = raw("kit", "GET", path[1])
    record(step, "it goes out as a picture and nothing else", code == 200 and head["Content-Type"] == "image/png" and head["X-Content-Type-Options"] == "nosniff" and "sandbox" in head["Content-Security-Policy"], head)
    direct = kali("curl", "-sk", "-m", "4", "-o", "/dev/null", "-w", "%{http_code}", "https://pictures.osa.test:8443/" + file.name, at_zone="apps")
    record(step, "nobody reaches the store but the shop", direct == "000", direct)
    said = wait(lambda: [a for a in lines("alerts.jsonl") if a["time"] >= since and a["title"] == "A file that the shop refuses"])
    record(step, "the refusals raise an alert", said, said)


def answer():
    step = NAME["answer"]
    join("kit")
    mark = secrets.token_hex(4)
    visit("kit", "say", f"<script>alert('{mark}')</script>")
    code, head, page = raw("kit", "GET", "/")
    record(step, "a script in a comment comes back as text", f"&lt;script&gt;alert(&#x27;{mark}&#x27;)&lt;/script&gt;" in page and "<script" not in page, page[-300:])
    WSTG["WSTG-INPV-02"] = ("A stored script in a comment", "<script" not in page)
    policy = head["Content-Security-Policy"]
    record(step, "the page's policy allows no script and no frame", "default-src 'none'" in policy and "script-src" not in policy and "unsafe" not in policy and "frame-ancestors 'none'" in policy, policy)
    nonces = [re.search(r"'nonce-([^']+)'", raw("kit", "GET", "/")[1]["Content-Security-Policy"])[1] for _ in range(2)]
    record(step, "the nonce for the page's own style is new each time", nonces[0] != nonces[1] and f'nonce="{nonces[0]}"' not in page, nonces)
    code, _, page = raw("kit", "GET", "/search?q=%3Cimg%20src=x%20onerror=alert(1)%3E")
    record(step, "what a visitor searched for comes back as text, in the heading and the title too", code == 200 and "<img" not in page and page.count("&lt;img") == 2, page[:400])


def log():
    step, name = NAME["log"], join("lea")
    phone, since, begun = device("lea"), now(), time.time()
    wrong = "a wrong long phrase " + secrets.token_hex(4)
    raw("lea", "POST", "/sign-in", f"name={name}", f"password={wrong}", "code=123987")
    raw("lea", "GET", "/orders/999999999")
    def seen(what):
        return [e for e in lines("events.jsonl") if e["time"] >= since and e["what"] == what and e.get("customer") == name]
    both = wait(lambda: seen("sign-in failed") and seen("access denied"))
    record(step, "a failed sign-in and a forbidden page both arrive within seconds", both, f"{time.time() - begun:.0f} s")
    text = (E / "events/events.jsonl").read_text()
    record(step, "no event holds a password, a code, a cookie or the app's secret", not any(s in text for s in (wrong, phone["password"], phone["second"], "123987", phone["cookie"].split("=", 1)[1])), "")
    for _ in range(5):
        raw("lea", "POST", "/sign-in", f"name={name}", "password=a wrong long phrase", "code=000000")
    said = wait(lambda: [a for a in lines("alerts.jsonl") if a["time"] >= since and a["title"] == "Many failed sign-ins for one customer" and a["customer"] == name])
    record(step, "five wrong tries for one customer raise an alert", said, said)
    told = at("omar", "site", "events", name)
    record(step, "Omar reads the events, and the shop that wrote them can't", '"sign-in failed"' in told and "denied" in told and "403" in inside("shopfront", "python", "-B", "-c",
           "from common import *; me = Caller('/run/id/svid.0.pem', '/run/id/svid.0.key')\ntry: me.send('https://site-events.osa.test:8443/events.jsonl')\nexcept Refused as e: print(e.code)"), told[:200])


def attack():
    step, begun = NAME["attack"], time.time()
    words = "admin login backup backup.zip .git/config .env server-status phpinfo.php config.json shopfront.py threat-model.json api debug console actuator test old".split()
    found = kali("sh", "-c", f"printf '%s\\n' {' '.join(words)} > /tmp/w; ffuf -k -s -mc all -fc 404 -rate 15 -w /tmp/w -u {SHOP}/FUZZ")
    works = kali("sh", "-c", f"echo search > /tmp/w; ffuf -k -s -mc all -fc 404 -w /tmp/w -u {SHOP}/FUZZ")
    WSTG["WSTG-CONF-04"] = (f"{len(words)} names of forgotten files and pages", found == "")
    record(step, "ffuf finds no forgotten file or page", found == "", found, "search" in works)
    ports = re.findall(r"^(\d+)/tcp +open", kali("nmap", "-Pn", "-p", "1-10000", "--min-rate", "2000", "store.osa.test", timeout=200), re.M)
    WSTG["WSTG-CONF-01"] = ("Ports of the edge", ports == ["8443"])
    record(step, "nmap finds one open port", ports == ["8443"], ports)
    time.sleep(2)
    code = kali("curl", "-sk", "-X", "TRACE", "-o", "/dev/null", "-w", "%{http_code}", SHOP + "/")
    WSTG["WSTG-CONF-06"] = ("The TRACE method", code == "405")
    record(step, "a method the shop doesn't use is refused", code == "405", code)
    report = {"date": now(), "by": "Kit", "release": running()["release"], "against": "OWASP Web Security Testing Guide 4.2", "tests": [{"id": k, "what": what, "found": "nothing" if ok else "A FLAW"} for k, (what, ok) in sorted(WSTG.items())]}
    (E / "pen-test.json").write_text(json.dumps(report, indent=2) + "\n")
    record(step, "the report has a date, the release and every test, and no flaw is open", len(WSTG) >= 6 and all(ok for _, ok in WSTG.values()), f"{WSTG} {time.time() - begun:.0f} s")


def fix():
    step = NAME["fix"]
    begun = time.time()
    said = at("omar", "release", "contains", "greeting")
    record(step, "one question lists every program with a library, from the signed parts lists", "parts lists read" in said and time.time() - begun < 60, said[-200:])
    join("lea")
    works, begun = visit("lea", "search", "tea"), time.time()
    at("mei", "site", "block", "^/search", "a flaw in the search")
    closed = wait(lambda: visit("lea", "search", "tea").startswith("403"))
    record(step, "a rule at the edge closes the path within seconds", closed and time.time() - begun < 20, f"{time.time() - begun:.0f} s", "tea 2.40" in works)
    record(step, "the rest of the shop stays open", "The shop" in visit("lea"), "")
    def searched():
        """How much of a long search the shop takes. The fix changes it, from 60 characters to 40 or back."""
        page = raw("lea", "GET", f"/search?q={'t' * 70}")
        return max(map(len, re.findall("t+", page[2]))) if page[0] == 200 else 0
    open_all()
    was = wait(searched)
    at("mei", "site", "block", "^/search", "a flaw in the search")
    before, began = running()["release"], time.time()
    number = propose("shorter-search")
    let_in = at("ravi", "release", "review", number, timeout=300)
    at("ana", "release", "wait", timeout=200)
    at("ana", "release", "approve", "last")
    alone = at("ana", "release", "run", "last")
    record(step, "the author's own approval doesn't put the fix live", "doesn't count" in alone and running()["release"] == before, alone)
    at("ravi", "release", "approve", "last")
    live = at("ana", "release", "run", "last")
    open_all()
    fixed = wait(lambda: searched() not in (0, was))
    record(step, "the fix goes through review, build, signature and approval, and is live within the hour", "running" in live and fixed and time.time() - began < 3600, f"{let_in[-100:]} {live} {time.time() - began:.0f} s")
    print(f"  the fix took {time.time() - began:.0f} s", file=sys.stderr)


def rebuild():
    step, name = NAME["rebuild"], join("lea")
    visit("lea", "buy", "3", "1")
    kept, begun = sorted((L / "backups").glob("*.dump"))[-1].stem, time.time()
    before = wait(lambda: (last := sorted((L / "backups").glob("*.dump"))[-1].stem) > kept and last, 60)   # a copy that has Lea's order
    before = wait(lambda: (last := sorted((L / "backups").glob("*.dump"))[-1].stem) > before and last, 60)
    release, stamp = running(), f"{before[:13]}:{before[13:15]}:{before[15:]}"
    sql("UPDATE product SET price = 1; INSERT INTO customer (name, password, second, failed, wait_until) VALUES ('intruder', 'x', 'x', 0, 0);")
    state = "SELECT max(price), (SELECT count(*) FROM customer WHERE name = 'intruder') FROM product"
    changed = sql(state)
    said = run(str(TOP / "lab"), "rebuild", "SP-008", stamp, timeout=300)
    after = running()
    record(step, "the shop is gone and back, with the same release, and its signature was checked again", "rebuilt in" in said and after["release"] == release["release"] and after["at"] > release["at"] and after["shopfront.py"] == release["shopfront.py"], said[-300:])
    record(step, "the data is from the moment that was asked for", sql(state) == "520|0", said[-100:], changed == "1|1")
    record(step, "nobody is signed in after a rebuild", raw("lea", "GET", "/orders")[0] == 403, "")
    said = wait(lambda: (got := visit("lea", "in")) and "honey 5.20" in got and got, 90)
    record(step, "Lea signs in again and finds the order", said, said or name)
    print(f"  the rebuild and its checks took {time.time() - begun:.0f} s", file=sys.stderr)


def keys():
    step = NAME["keys"]
    join("lea")
    works = raw("lea", "GET", "/orders")[0]
    account = subprocess.Popen(["docker", "exec", "osa-sp-008-shopfront-1", "python", "-Bu", "/house.py", "hold"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    first = account.stdout.readline().strip()
    said = at("mei", "site", "rotate")
    ended = wait(lambda: raw("lea", "GET", "/orders")[0] == 403, 15)
    record(step, "every session ends", ended, said, works == 200)
    inside("shopfront", "touch", "/tmp/again")
    second = account.communicate(timeout=90)[0].strip()
    inside("shopfront", "rm", "-f", "/tmp/again")
    record(step, "a copied database account is refused", second.startswith("refused: 28"), second, "signs in" in first)
    record(step, "the shop goes on with new keys, and Lea can sign in", wait(lambda: "Your orders" in visit("lea", "in"), 60), said)
    read = at("mei", "sh", "-c", "python -B - <<'P'\nimport json, sys\nsys.path.insert(0, '/')\nfrom common import *\nme = Caller('/me.pem', '/me-key.pem')\n"
        "t = json.loads(me.send(KEYS + 'shopfront/auth/cert/login', 'POST', b'{\"name\": \"site-admin\"}'))['auth']['client_token']\n"
        "for p in ('secret/data/session', 'database/creds/shopfront'):\n    try: me.send(KEYS + 'shopfront/' + p, headers={'X-Vault-Token': t}); print('read')\n    except Refused as e: print(e.code)\nP")
    record(step, "Mei can replace a key and can't read one", read.split() == ["403", "403"], read, "is new" in said)


if __name__ == "__main__":
    begun = time.time()
    open_all()
    for test in (think, bare, arrive, passes, signin, session, check, query, upload, answer, log, attack, ship, fix, rebuild, keys):
        guarded(test)
    versions = {"release": running()["release"]}
    sys.exit(finish(HERE, STEPS, versions, begun))
