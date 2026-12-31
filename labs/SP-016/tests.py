#!/usr/bin/env python3
"""Tries the sixteen steps of SP-016, each with the test the pattern gives for it. Run it with: lab test"""

import json
import os
import re
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOP = HERE.parent.parent
sys.path[:0] = [str(TOP / "base")]
from results import LAB, finish, guarded, record  # noqa: E402

STEPS = [
    ("register", "Register each published service", "The data and the review date. The register has the owner, both ends, the port and the end date"),
    ("deny", "Deny all traffic by default", ""),
    ("admit", "Admit published services only", ""),
    ("check", "Check each request", "A scanner. The lab's rule looks for the EICAR text alone"),
    ("open", "Open one internal connection", ""),
    ("identify", "Identify the calling server", ""),
    ("request", "Request an external site", ""),
    ("allow", "Allow approved destinations only", "A scanner for the downloads that the proxy opens"),
    ("block", "Block other outbound traffic", ""),
    ("leave", "Connect to the approved site", ""),
    ("signin", "Single access route", "The gateway itself, which SP-037's lab builds"),
    ("harden", "Harden and patch each server", "A CIS Benchmark, and an urgent patch in a rehearsal"),
    ("log", "Send logs out of the DMZ", "Syslog. The lab sends the same records with Fluent Bit's own protocol over TLS"),
    ("watch", "Investigate unusual activity", "A case with a named analyst, which SP-031's lab has"),
    ("isolate", "Isolate the compromised server", "A copy of the memory and the disk"),
    ("rebuild", "Rebuild from a clean image", ""),
]
NAME = {ident: name for ident, name, _ in STEPS}
L, E = LAB / "sp-016", LAB / "evidence/sp-016"
SERVERS = ("front", "mail-in", "web-proxy", "resolver", "mail-out", "name-server")
WHERE = json.loads((LAB / "network/addresses.json").read_text())["machines"]
IMAGE, USER = "osa-dmz:lab", f"{os.environ['LAB_UID']}:{os.environ['LAB_GID']}"


def run(*args, stdin=None, timeout=90):
    try:
        out = subprocess.run(args, input=stdin or "", capture_output=True, text=True, timeout=timeout)
        return (out.stdout + out.stderr).strip()
    except subprocess.TimeoutExpired:
        return "timed out"


def at(who, *cmd, **more):
    return run("bash", str(TOP / "base/desk.sh"), str(HERE), who, *cmd, **more)


def dmz(who, *words, **more):
    text = at(who, "dmz", *words, **more)
    try:
        return json.loads(text)
    except ValueError:
        return text


def beside(server, *cmd, mounts=(), **more):
    """A command in a server's own network: what an attacker who holds that server could try, with better tools than the server has."""
    return run("docker", "run", "--rm", "--init", "--network", f"container:osa-sp-016-{server}-1", "-u", USER, "-v", f"{L}/lab:/lab:ro", "-v", f"{LAB}/network/addresses.json:/addresses.json:ro",
               *[x for m in mounts for x in ("-v", m)], IMAGE, *cmd, **more)


def outside(*cmd, zone="osa-outside", mounts=(), **more):
    """A machine that nobody knows, in the zone that is named."""
    return run("docker", "run", "--rm", "--init", "--network", zone, "-u", USER, "-v", f"{LAB}/network/hosts:/etc/hosts:ro", "-v", f"{L}/lab:/lab:ro", "-v", f"{LAB}/network/addresses.json:/addresses.json:ro",
               *[x for m in mounts for x in ("-v", m)], IMAGE, *cmd, **more)


def lines(path):
    out = []
    for line in path.read_text().splitlines() if path.exists() else []:
        try:
            out.append(json.loads(line))
        except ValueError:
            pass
    return out


def flows(after, **having):
    return [r for r in lines(LAB / "sp-017/records/records.jsonl") if r["time"] >= after and all(str(v) == str(r.get(k, "")) for k, v in having.items())]


def alerts(after, what, **having):
    return [r for r in lines(E / "alerts/alerts.jsonl") if r["time"] >= after and r["what"] == what and all(r.get(k) == v for k, v in having.items())]


def records(server, text, after=0):
    return [r for r in lines(E / "records/records.jsonl")[after:] if r.get("host") == server and text in str(r.get("log", ""))]


def wait(ready, seconds=40):
    until = time.time() + seconds
    while time.time() < until:
        if got := ready():
            return got
        time.sleep(0.5)
    return ready()


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def firewall(which, *words, stdin=None):
    pid = run("docker", "inspect", "-f", "{{.State.Pid}}", which)
    return run("sudo", "nsenter", "-t", pid, "-n", "nft", *words, stdin=stdin)


SCAN = """
import json, socket, sys
from concurrent.futures import ThreadPoolExecutor
where = json.load(open("/addresses.json"))["machines"]
targets = [(n, a) for n in sys.argv[1].split(",") for a in where[n + ".osa.test"]] + [("outer-firewall", "203.0.113.1")]
ports = [*range(1, 1025), 1433, 1521, 2375, 3000, 3128, 3129, 3306, 3389, 5432, 5900, 5985, 6379, 8000, 8080, 8443, 8444, 8445, 8888, 9200, 10250, 24224, 27017]
question = bytes.fromhex("123401000001000000000000") + b"\\x05front\\x03osa\\x04test\\x00\\x00\\x01\\x00\\x01"
def tcp(job):
    (name, address), port = job
    try:
        socket.create_connection((address, port), 1.5).close()
        return name, port, "tcp"
    except OSError:
        return None
def udp(job):
    (name, address), port = job
    with socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_DGRAM) as wire:
        wire.settimeout(2)
        try:
            wire.sendto(question, (address, port)); wire.recvfrom(600)
            return name, port, "udp"
        except OSError:
            return None
with ThreadPoolExecutor(400) as pool:
    found = {x for x in pool.map(tcp, [(t, p) for t in targets for p in ports]) if x}
    found |= {x for x in pool.map(udp, [(t, p) for t in targets for p in (53, 67, 123, 161, 500, 514, 1900, 5353)]) if x}
print(json.dumps(sorted(found)))
"""


def register():
    step = NAME["register"]
    rules = dmz("nils", "published")
    listed = {(r["to"], r["port"], r.get("over", "tcp")) for r in rules}
    record(step, "each published service has an owner, a reason and an end date", len(rules) >= 4 and all(r.get("owner") and r.get("reason") and r.get("ends") for r in rules), rules)
    found = {tuple(x) for x in json.loads(outside("python", "-c", SCAN, ",".join(SERVERS)))}
    record(step, "a scan of every public address, TCP and UDP, finds what the register lists and nothing else", found == listed, f"open: {sorted(found)}, listed: {sorted(listed)}", len(found) > 0)


def deny():
    step, began = NAME["deny"], now()
    for six in ((), ("6",)):
        said = {f"{server}:{port}": outside("python", "/try.py", server, str(port), *six) for server, port in (("web-proxy", 3129), ("enquiries", 8443), ("dmz-logs", 24224))}
        record(step, f"from outside, ports that no rule names, over IPv{six[0] if six else 4}", all("dropped" in s for s in said.values()), said, outside("python", "/try.py", "front", "8443", *six) == "open")
        said = {f"{target}:{port}": beside("front", "python", "/try.py", target, str(port), *six) for target, port in (("mailbox", 25), ("enquiries", 22), ("ledger", 8443))}
        record(step, f"from a server of the DMZ, over IPv{six[0] if six else 4}", all("dropped" in s for s in said.values()), said, beside("front", "python", "/try.py", "enquiries", "8443", *six) == "open")
    seen = wait(lambda: flows(began, **{"from": "front", "to": "mailbox", "port": 25, "answer": "refused"}))
    record(step, "the drops are on record, with the names of both machines", seen, seen[:1])


def admit():
    step = NAME["admit"]
    many = "import ssl,urllib.request as u,urllib.error as e,collections,json\nfrom concurrent.futures import ThreadPoolExecutor as P\nc=ssl.create_default_context(cafile='/lab/ca.pem')\n" \
           "def get(_):\n try:\n  return u.urlopen('https://front.osa.test:8443/',context=c,timeout=20).status\n except e.HTTPError as x: return x.code\n except OSError as x: return type(x).__name__\n" \
           "print(json.dumps(collections.Counter(map(str,P(40).map(get,range(400))))))"
    other, flood = [], {}
    job = threading.Thread(target=lambda: flood.update(json.loads(outside("python", "-c", many))))
    job.start()
    while job.is_alive():
        other += outside("sh", "-c", "for n in 1 2 3; do curl -s -o /dev/null -w '%{http_code} ' --cacert /lab/ca.pem https://front.osa.test:8443/; done").split()   # three at a time, since on a busy machine there is room for one start only
    record(step, "a flood from one address meets the limit", flood.get("429", 0) > 100, flood, flood.get("200", 0) > 20)
    record(step, "others are served meanwhile", len(other) > 1 and set(other) == {"200"}, other)
    old = outside("curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "--tlsv1.1", "--tls-max", "1.1", "--ciphers", "ALL:@SECLEVEL=0", "--cacert", "/lab/ca.pem", "https://front.osa.test:8443/")
    record(step, "TLS 1.1 is refused", "protocol version" in old or "handshake" in old, old, outside("curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--tlsv1.2", "--tls-max", "1.2", "--cacert", "/lab/ca.pem", "https://front.osa.test:8443/") == "200")


def check():
    step, word, begun = NAME["check"], uuid.uuid4().hex[:8], len(lines(E / "records/records.jsonl"))
    held = lambda text: [r for r in lines(E / "enquiries/enquiries.jsonl") if text in str(r)]   # noqa: E731
    good = dmz("lea", "ask", f"Do you open on Sunday? {word}")
    record(step, "an ordinary question arrives at the application", isinstance(good, dict) and good["answer"] == 200 and held(word), good)
    virus = dmz("lea", "ask", f"A file for you {word}-v", "--virus")
    record(step, "an upload of the EICAR file is refused, and the application never sees it", isinstance(virus, dict) and virus["answer"] == 403 and not held(f"{word}-v"), virus, bool(held(word)))
    attack = dmz("lea", "ask", f"{word}-s' UNION SELECT name, password FROM users WHERE '1'='1' --")
    record(step, "so is a question that carries an SQL injection", isinstance(attack, dict) and attack["answer"] == 403 and not held(f"{word}-s"), attack, bool(held(word)))
    curl = lambda *a: outside("curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--cacert", "/lab/ca.pem", *a)   # noqa: E731
    said = {"a method": curl("-X", "DELETE", "https://front.osa.test:8443/enquiries"), "a path": curl(f"https://front.osa.test:8443/admin-{word}"), "climbing": curl("--path-as-is", "https://front.osa.test:8443/../../etc/passwd"),
            "size": curl("--data-binary", "@/usr/lib/squid/../../sbin/squid", "-m", "20", "https://front.osa.test:8443/enquiries")}
    record(step, "a method, a path and a size that the application doesn't take stop at the proxy", all(code[:1] == "4" for code in said.values()) and not held(f"admin-{word}"), said)
    broken = outside("python", "-c", "import socket,ssl\nc=ssl.create_default_context(cafile='/lab/ca.pem').wrap_socket(socket.create_connection(('front.osa.test',8443),5),server_hostname='front.osa.test')\nc.sendall(b'GET / HTTP/1.1\\r\\nHost: front.osa.test\\r\\nbroken header\\x00\\r\\n\\r\\n')\nprint(c.recv(60))")
    record(step, "a malformed request gets an error from the proxy", " 400 " in broken, broken)
    log = wait(lambda: records("front", "SQL Injection", begun))
    text = " ".join(str(r) for r in lines(E / "records/records.jsonl")[begun:] if r.get("host") == "front")
    typed = [t for t in (f"{word}-s", f"{word}-v", "UNION", "Do you open", "A file for you") if t in text]   # the address of a page may be there: it says what somebody looked for
    record(step, "the firewall's log says why it refused, and leaves out what people typed", log and not typed, f"in the log: {typed}. {re.findall('"message": ?"([^"]+)', text)[:3]}")
    mail = {what: dmz("lea", "mail", to, f"{what} {word}", *more) for what, to, more in (("ordinary", "ana@osa.test", ()), ("a virus", "ana@osa.test", ("--virus",)), ("a stranger", "nobody@osa.test", ()), ("relaying", "somebody@elsewhere.test", ()))}
    inbox = wait(lambda: run("docker", "exec", "osa-sp-016-mailbox-1", "grep", "-rl", f"ordinary {word}", "/mail/ana"))
    record(step, "ordinary mail arrives in Ana's mailbox", mail["ordinary"].get("taken") and "/mail/ana" in inbox, f"{mail['ordinary']} {inbox}")
    record(step, "a virus, an unknown person and another domain are refused at the door", not any(mail[k].get("taken", True) for k in ("a virus", "a stranger", "relaying")), {k: v.get("why") for k, v in mail.items()}, mail["ordinary"].get("taken"))


def one_connection():
    step, began = NAME["open"], now()
    said = {port: beside("front", "python", "/try.py", "enquiries", str(port)) for port in (3389, 445)}
    record(step, "from the reverse proxy, remote desktop and file sharing on the application's server are dropped", all("dropped" in s for s in said.values()), said, beside("front", "python", "/try.py", "enquiries", "8443") == "open")
    seen = wait(lambda: alerts(began, "a server of the DMZ tried a connection that no rule names", server="front", port=3389))
    record(step, "each of them raises an alert", seen, seen[:1])


def identify():
    step = NAME["identify"]
    get = ("curl", "-sS", "-m", "8", "-o", "/dev/null", "-w", "%{http_code}", "--cacert", "/lab/ca.pem", "https://enquiries.osa.test:8443/")
    inside = lambda name=None: outside(*get[:-1], *(["--cert", f"/k/{name}.pem", "--key", f"/k/{name}-key.pem"] if name else []), get[-1], zone="osa-apps", mounts=[f"{L}/keys/{name}:/k:ro"] if name else [])   # noqa: E731
    good, none, other = inside("front"), inside(), inside("mail-in")
    record(step, "an internal computer without a certificate gets no answer", "200" not in none and ("alert" in none or "certificate" in none or "reset" in none), none, good == "200")
    record(step, "another server's certificate, from the same authority, is refused", other == "403", other, good == "200")


def request():
    step = NAME["request"]
    good = dmz("ana", "open", "https://supplier.test/")
    fine = isinstance(good, dict) and "This is supplier.test" in good.get("page", "")
    record(step, "Ana opens an approved site through the proxy", fine, good)
    name, address = dmz("ana", "open", "https://supplier.test/", "--direct"), at("ana", "curl", "-sS", "-m", "6", "-k", "https://203.0.113.70/")
    record(step, "without the proxy it opens neither by name nor by address", "no page" in name and ("timed out" in address or "Failed to connect" in address or "unreachable" in address), f"{name} {address}", fine)
    bare = at("ana", "curl", "-sS", "-m", "8", "--proxy", "https://web-proxy.osa.test:3129", "--proxy-cacert", "/lab/ca.pem", "--cacert", "/lab/internet-ca.pem", "https://supplier.test/")
    record(step, "a computer without a device certificate gets nothing from the proxy", "This is" not in bare and "curl:" in bare, bare, fine)


def server(url, *more, ca="/lab/inspect-ca.pem"):
    """What the application's server gets through the proxy: the code, and the line of the page that matters."""
    got = beside("enquiries", "curl", "-sS", "-m", "10", "-w", "\n%{http_code}", "--proxy", f"http://{WHERE['web-proxy.osa.test'][0]}:3128", "--cacert", ca, *more, url)
    return f"{' '.join(re.findall('^[0-9]{3}$', got, re.M))} {' '.join(re.findall('This is [a-z.]+|Access Denied|X509_V[A-Z_]+|curl: .*', got))}"


def allow():
    step, began, begun = NAME["allow"], now(), len(lines(E / "records/records.jsonl"))
    good, bad = server("https://supplier.test/"), server("https://unlisted.test/")
    record(step, "from an internal server, a site that isn't on its list is refused", "This is" not in bad and "403" in bad, bad, "This is supplier.test" in good)
    seen = wait(lambda: records("web-proxy", "unlisted.test", begun))
    record(step, "and the refusal is on record", seen and "403" in str(seen), seen[:1])
    asked = beside("enquiries", "dig", "+time=2", "+tries=1", "@203.0.113.70", "supplier.test")
    dropped = wait(lambda: flows(began, **{"from": "enquiries", "port": 53, "answer": "refused"}))
    record(step, "a question to a public DNS server is dropped, and on record", "ANSWER: 1" not in asked and dropped, f"{asked[-80:]} {dropped[:1]}", "NOERROR" in run("docker", "exec", "osa-sp-016-internet-names-1", "dig", "@127.0.0.1", "supplier.test"))
    where = WHERE["resolver.osa.test"][0]
    signed, forged = beside("web-proxy", "dig", "+dnssec", f"@{where}", "supplier.test"), beside("web-proxy", "dig", "+dnssec", f"@{where}", "broken.test")
    record(step, "a name with a good signature resolves, and one that was changed on the way doesn't", "SERVFAIL" in forged and "203.0.113.99" not in forged, forged[:200], " ad" in signed.split("flags:")[1][:20] and "203.0.113.70" in signed)
    seen = wait(lambda: alerts(began, "a name with a bad signature"))
    record(step, "the bad signature raises an alert", seen, seen[:1])
    shown = beside("enquiries", "curl", "-sSv", "-m", "10", "--proxy", f"http://{WHERE['web-proxy.osa.test'][0]}:3128", "--cacert", "/lab/inspect-ca.pem", "https://supplier.test/")
    record(step, "the proxy opens the server's TLS, so its certificate comes from the inspection authority", "inspection CA" in shown and "This is supplier.test" in shown, shown[-200:])


def block():
    step, began = NAME["block"], now()
    web = beside("front", "curl", "-sS", "-m", "5", "-k", "https://203.0.113.70/")
    dns = beside("front", "dig", "+time=2", "+tries=1", "@203.0.113.70", "supplier.test")
    works = "This is" in beside("web-proxy", "curl", "-sS", "-m", "5", "-k", "https://203.0.113.70/")
    record(step, "from the reverse proxy, a website and a public DNS server don't answer", "This is" not in web and "NOERROR" not in dns, f"{web} {dns[-60:]}", works)
    seen = wait(lambda: {r["port"] for r in alerts(began, "a server of the DMZ tried a connection that no rule names", server="front")} >= {443, 53})
    record(step, "two drops, two alerts", seen, alerts(began, "a server of the DMZ tried a connection that no rule names", server="front")[-2:])
    wrong = {f"{s}:{p}": beside(s, "python", "/try.py", "internet", str(p), timeout=15) for s, p in (("mail-out", 443), ("web-proxy", 25), ("resolver", 443))}
    record(step, "an outbound server leaves by its own port alone", all("dropped" in v for v in wrong.values()), wrong, beside("mail-out", "python", "/try.py", "internet", "25") == "open")
    sent = run("docker", "exec", "-i", "osa-sp-016-mailbox-1", "sendmail", "-f", "ana@osa.test", "lea@supplier.test", stdin="Subject: an answer\n\nYes, on Sunday too.\n")
    left = wait(lambda: [r for r in lines(E / "internet/internet.jsonl") if r["time"] >= began and "mail" in r])
    record(step, "mail to a supplier leaves through the outbound relay", left and "lea@supplier.test" in str(left), f"{sent} {left[-1:]}")


def leave():
    step = NAME["leave"]
    opened, passed = server("https://expired.test/"), dmz("ana", "open", "https://expired.test/")
    record(step, "a site with an expired certificate gives no page where the proxy opens the TLS", "HAS_EXPIRED" in opened and "This is" not in opened, opened, "This is supplier.test" in server("https://supplier.test/"))
    record(step, "nor where the TLS passes through and Ana's computer checks it", isinstance(passed, dict) and "no page" in passed and "expired" in str(passed), passed, "page" in dmz("ana", "open", "https://supplier.test/"))


def signin():
    step = NAME["signin"]
    here = {"outside": outside("python", "/try.py", "203.0.113.1", "8445"), "a server of the DMZ": beside("front", "python", "/try.py", "outer-firewall", "8445"), "the office": outside("python", "/try.py", "outer-firewall", "8445", zone="osa-users"),
            "the inner one, from the office": outside("python", "/try.py", "zone-firewall", "8445", zone="osa-users")}
    record(step, "a firewall's management port doesn't answer to the internet, the DMZ or the office", all("dropped" in v for v in here.values()), here, at("omar", "try", "outer-firewall", "8445") == "open")


def harden():
    step = NAME["harden"]
    ports = {s: sorted({int(x.split()[1].split(":")[1], 16) for x in run("docker", "exec", f"osa-sp-016-{s}-1", "cat", "/proc/net/tcp", "/proc/net/tcp6").splitlines() if " 0A " in x and "0100007F" not in x.split()[1] and "0B00007F" not in x.split()[1]}) for s in SERVERS}
    record(step, "each server listens for its one job", ports == {"front": [8080, 8443], "mail-in": [25], "web-proxy": [3128, 3129], "resolver": [53], "mail-out": [25], "name-server": [53]}, ports)
    about = json.loads(run("docker", "inspect", *[f"osa-sp-016-{s}-1" for s in SERVERS]))
    loose = [c["Name"] for c in about if c["HostConfig"]["CapDrop"] != ["ALL"] or not any("no-new-privileges" in o for o in c["HostConfig"]["SecurityOpt"] or []) or c["HostConfig"]["Privileged"]]
    record(step, "each runs without the machine's administrator rights, and can't gain any", not loose, loose or "all six")


def logs():
    step, began, word = NAME["log"], now(), uuid.uuid4().hex[:8]
    run("docker", "stop", "-t", "2", "osa-sp-016-front-shipper-1")
    try:
        quiet = wait(lambda: alerts(began, "a server of the DMZ fell silent", server="front"), 60)
        record(step, "a server that stops sending its logs raises an alert", quiet, quiet[:1])
        up = outside("curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--cacert", "/lab/ca.pem", "-A", f"browser-{word}", "https://front.osa.test:8443/")
        record(step, "its service goes on", up == "200", up)
    finally:
        run("docker", "start", "osa-sp-016-front-shipper-1")
    late = wait(lambda: records("front", word))
    record(step, "the records of that time arrive once the logs flow again", late, late[:1])
    pid, marks = run("docker", "inspect", "-f", "{{.State.Pid}}", "osa-firewall"), [f"cut-{word}-{n}" for n in range(5)]
    nft = lambda *words: run("sudo", "nsenter", "-t", pid, "-n", "nft", *words)
    nft("insert", "rule", "inet", "lab", "forward", "ip", "saddr", WHERE["front.osa.test"][0], "tcp", "dport", "24224", "counter", "drop", "comment", "the-logs-are-cut")
    try:
        for mark in marks:
            outside("curl", "-s", "-o", "/dev/null", "--cacert", "/lab/ca.pem", "-A", mark, "https://front.osa.test:8443/")
        time.sleep(4)
        run("docker", "restart", "-t", "2", "osa-sp-016-dmz-logs-1")   # the connection dies with it, as it does by itself after a quarter of an hour
        early = sum(bool(records("front", mark)) for mark in marks)
    finally:
        nft("delete", "rule", "inet", "lab", "forward", "handle", re.search(r'the-logs-are-cut" # handle (\d+)', nft("-a", "list", "chain", "inet", "lab", "forward"))[1])
    came = wait(lambda: all(records("front", mark) for mark in marks), 60)
    record(step, "five requests while the way to the records was cut and the receiver started again are all there afterwards", came and not early, f"{sum(bool(records('front', mark)) for mark in marks)} of 5, {early} before the way was open again")
    tried = {s: run("docker", "exec", f"osa-sp-016-{s}-1", "ls", "/records") for s in ("front", "mail-in")}
    record(step, "a server of the DMZ can't read or delete what it sent", all("No such file" in v for v in tried.values()) and "dropped" in beside("front", "python", "/try.py", "flow-records", "8443"), tried)


def watch():
    step, began = NAME["watch"], now()
    beside("name-server", "python", "/try.py", "internet", "8080")
    seen = wait(lambda: alerts(began, "a server of the DMZ tried a connection that no rule names", server="name-server"))
    record(step, "an outbound connection from a published server raises an alert", seen, seen[:1])
    firewall("osa-outer", "insert", "rule", "inet", "lab", "managed", "tcp", "dport", "3389", "accept", "comment", '"by-hand"')
    seen = wait(lambda: alerts(began, "a firewall's rules changed without an approval"), 60)
    record(step, "so does a rule that somebody adds to the outer firewall by hand", seen and "outer" in str(seen), seen[:1])
    put, back = "by-hand" in firewall("osa-outer", "list", "chain", "inet", "lab", "managed"), at("nils", "zones", "again")
    left = "by-hand" in firewall("osa-outer", "list", "chain", "inet", "lab", "managed")
    record(step, "and Nils brings both firewalls back to the approved rules with one command", not left, back, put)


def isolate():
    step = NAME["isolate"]
    held = subprocess.Popen(["docker", "run", "--rm", "--init", "--network", "osa-outside", "-u", USER, "-v", f"{LAB}/network/hosts:/etc/hosts:ro", IMAGE, "python", "-u", "/try.py", "--hold", "mail-in", "25"], stdout=subprocess.PIPE, text=True)
    first = held.stdout.readline().strip()
    try:
        cut = dmz("omar", "isolate", "mail-in", "an exercise")
        record(step, "one order cuts a server off on both firewalls", isinstance(cut, dict) and all("mail-in" in cut.get(w, []) for w in ("zone-firewall", "outer-firewall")), cut)
        try:
            rest = held.communicate(timeout=30)[0].strip()
        except subprocess.TimeoutExpired:
            held.kill()
            rest = "still open"
        said = {"new, from outside": outside("python", "/try.py", "mail-in", "25"), "new, to the inside": beside("mail-in", "python", "/try.py", "mailbox", "25"), "to the records": beside("mail-in", "python", "/try.py", "dmz-logs", "24224")}
        record(step, "the open session ends, and no new one starts", rest.startswith("stopped") and all("dropped" in v for v in said.values()), f"{rest} {said}", first == "open")
        others = {"front": outside("curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "--cacert", "/lab/ca.pem", "https://front.osa.test:8443/"), "the way out": dmz("ana", "open", "https://supplier.test/")}
        record(step, "the other services keep running", others["front"] == "200" and "page" in others["the way out"], others)
    finally:
        back = dmz("omar", "release", "mail-in")
    record(step, "and it works again after the release", wait(lambda: outside("python", "/try.py", "mail-in", "25") == "open", 20), back)


def rebuild():
    step = NAME["rebuild"]
    serial = lambda: run("openssl", "x509", "-in", str(L / "keys/front/front.pem"), "-noout", "-serial")   # noqa: E731
    before = serial()
    said = run("bash", str(HERE / "rebuild.sh"), timeout=300)
    show = outside("python", "-c", "import ssl,socket\nc=ssl.create_default_context(cafile='/lab/ca.pem').wrap_socket(socket.create_connection(('front.osa.test',8443),5),server_hostname='front.osa.test')\nprint(c.getpeercert()['serialNumber'])")
    record(step, "the reverse proxy comes back from its image, with a new certificate", "is rebuilt in" in said and serial() != before and show == serial().split("=")[1], f"{said.splitlines()[-1:]} {show}")
    old = outside("curl", "-sS", "-m", "8", "-o", "/dev/null", "-w", "%{http_code}", "--cacert", "/lab/ca.pem", "--cert", "/k/front.pem", "--key", "/k/front-key.pem", "https://enquiries.osa.test:8443/", zone="osa-apps", mounts=[f"{L}/old:/k:ro"])
    page = dmz("lea", "ask", "Are you back?")
    record(step, "the application refuses the old certificate", old == "403", old, isinstance(page, dict) and page["answer"] == 200)


def main():
    begun = time.time()
    for test in (register, deny, admit, check, one_connection, identify, request, allow, block, leave, signin, harden, logs, watch, isolate, rebuild):
        guarded(test)
    versions = {"core rule set": "4.32.0", "nginx": run("docker", "exec", "osa-sp-016-front-1", "nginx", "-v").split("/")[-1], "postfix": run("docker", "exec", "osa-sp-016-mail-in-1", "postconf", "-h", "mail_version"),
                "squid": run("docker", "exec", "osa-sp-016-web-proxy-1", "squid", "-v").split("Version ")[-1].split()[0], "unbound": run("docker", "exec", "osa-sp-016-resolver-1", "unbound", "-V").split("Version ")[-1].split()[0]}
    return finish(HERE, STEPS, versions, begun)


if __name__ == "__main__":
    sys.exit(main())
