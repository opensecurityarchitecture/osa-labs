#!/usr/bin/env python3
"""Checks the shared server and the calls to it, on this machine alone: who is calling, what a refusal says, and what a stranger can't do. It needs OpenSSL and no lab."""

import contextlib
import html
import http.client
import io
import json
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

import common
import s3
from common import No, program_call, serve, sign, signed

HERE = Path(tempfile.mkdtemp(prefix="osa-parts-"))
bad, count, log = [], 0, io.StringIO()


def check(what, good, seen=""):
    global count
    count += 1
    bad.extend([] if good else [what])
    print(f"{'ok  ' if good else 'BAD '} {what}" + ("" if good else f": {str(seen)[:300]}"))


def openssl(*words):
    subprocess.run(["openssl", *map(str, words)], cwd=HERE, check=True, capture_output=True)


def made(name, common_name, names, by="ca"):
    openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-keyout", f"{name}-key.pem", "-out", "csr", "-subj", f"/CN={common_name}")
    (HERE / "more").write_text(f"basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth,clientAuth\nsubjectAltName={names}\n")
    openssl("x509", "-req", "-in", "csr", "-CA", f"{by}.pem", "-CAkey", f"{by}-key.pem", "-days", "2", "-out", f"{name}.pem", "-extfile", "more")


def free():
    with socket.create_server(("", 0)) as s:
        return s.getsockname()[1]


def pair(name):
    return str(HERE / f"{name}.pem"), str(HERE / f"{name}-key.pem")


def start(answer, **how):
    port = free()
    threading.Thread(target=lambda: serve(answer, pair=pair("server"), port=port, **{"callers": TRUST, **how}), daemon=True).start()
    for _ in range(100):
        with contextlib.suppress(OSError):
            socket.create_connection(("127.0.0.1", port), 1).close()
            return f"https://localhost:{port}/"
        time.sleep(0.02)
    raise SystemExit("the server didn't start")


def ask(url, method="GET", body=None, who="ana", **more):
    try:
        return program_call(url, method, body, pair=pair(who) if who else None, trust=TRUST, **more)
    except No as no:
        return no.code, no.why
    except (OSError, http.client.HTTPException) as error:
        return "no answer", type(error).__name__


def refused(said, *codes):
    return isinstance(said, tuple) and said[0] in codes


def wire(url, text, again=b""):
    """A request written by hand, for what no well-behaved caller sends."""
    context = ssl.create_default_context(cafile=TRUST)
    context.load_cert_chain(*pair("ana"))
    with context.wrap_socket(socket.create_connection(("127.0.0.1", int(url.rsplit(":", 1)[1].strip("/"))), 5), server_hostname="localhost") as line:
        line.sendall(text + again)
        out = b""
        with contextlib.suppress(OSError):
            while piece := line.recv(65536):
                out += piece
    return out.decode(errors="replace")


for name in ("ca", "other"):
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-days", "2", "-keyout", f"{name}-key.pem", "-out", f"{name}.pem", "-subj", f"/CN={name}", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
TRUST = str(HERE / "ca.pem")
made("server", "server", "DNS:localhost"); made("ana", "ana", "DNS:ana.people.osa.test"); made("laptop", "ana", "DNS:ana.devices.osa.test")
made("billing", "billing", "URI:spiffe://osa.test/billing"); made("stranger", "ana", "DNS:ana.people.osa.test", by="other")


def answer(call):
    match call.path:
        case "/who": return {"person": call.person, "program": call.program, "device": call.device, "issuer": call.issuer}
        case "/body": return {"got": call.body}
        case "/no": raise No(409, "not today")
        case "/away": raise ConnectionRefusedError("the secret address 10.0.0.9")
        case "/wrong": return {"n": int(call.body["n"])}
        case "/field": return {"n": call.body.get("n")}
        case "/elsewhere": return 302, "", {"Location": "https://localhost/other"}
        case "/pieces": return (part for part in (b"one ", b"two"))
        case "/bytes": return b"\x00\x01"
        case "/short": return 200, b"half", {"Content-Length": "8"}
        case "/broken": raise RuntimeError("nobody thought of this: 4111")
    raise No(404, "no such service")


class Nameless(common.Call):
    """What the server would see if the connection let somebody in without a certificate."""

    def __init__(self, *given):
        super().__init__(*given)
        self.person = self.program = self.device = None


url, open_url, form_url, long_url = start(answer), start(answer, known=None), start(answer, forms=True, known=False), start(answer, largest=3_000_000, stays=True)
nameless_url = start(answer, call=Nameless)

check("a person's certificate names the person", ask(url + "who")["person"] == "ana", ask(url + "who"))
check("a program is known by its identity, and is nobody's person", (got := ask(url + "who", who="billing"))["program"] == "billing" and got["person"] is None, got)
check("a computer doesn't speak for its user", (got := ask(url + "who", who="laptop"))["device"] == "ana.devices.osa.test" and got["person"] is None, got)
check("without a certificate there is no answer", refused(ask(url + "who", who=None), "no answer"), ask(url + "who", who=None))
check("should the first lock fail, a caller without a name is refused all the same", refused(ask(nameless_url + "who"), 403), ask(nameless_url + "who"))
check("a certificate of another authority gets no answer", refused(ask(url + "who", who="stranger"), "no answer"), ask(url + "who", who="stranger"))
check("where a certificate is up to the caller, a caller without one is nobody", ask(open_url + "who", who=None)["person"] is None, ask(open_url + "who", who=None))
check("there too, a certificate of another authority gets no answer", refused(ask(open_url + "who", who="stranger"), "no answer"), ask(open_url + "who", who="stranger"))

check("a refusal has its code and its reason", ask(url + "no") == (409, "not today"), ask(url + "no"))
check("an unknown address is refused", ask(url + "nowhere") == (404, "no such service"), ask(url + "nowhere"))
with contextlib.redirect_stdout(log):
    away, wrong, broken = ask(url + "away"), ask(url + "wrong", "POST", {"n": "4111 1111 1111 1111"}), ask(url + "body", "POST", b"{not json")
check("a service that is away gives 503, and its address stays inside", away == (503, "a service this one needs doesn't answer"), away)
check("a wrong value gives 400", wrong == (400, "that isn't a request this service knows"), wrong)
check("text that isn't JSON gives 400", refused(broken, 400), broken)
with contextlib.redirect_stdout(log):
    listed = ask(url + "field", "POST", [1, 2])
check("a list where fields belong gives 400", refused(listed, 400), listed)
check("the log says where it went wrong", "ValueError in check.py, line " in log.getvalue() and "JSONDecodeError in common.py, line " in log.getvalue(), log.getvalue())
check("the log holds nothing of what was typed", "4111" not in log.getvalue() and "10.0.0.9" not in log.getvalue(), log.getvalue())
with contextlib.redirect_stdout(new := io.StringIO()):
    odd = [ask(url + "broken"), ask(url + "body", "POST", b"[" * 200_000)]
check("whatever else goes wrong gives 500, and the log has the place", all(refused(one, 500) for one in odd) and "RuntimeError in check.py, line " in new.getvalue() and "4111" not in new.getvalue(), (odd, new.getvalue()))
check("half an answer is no answer", ask(url + "short") == ("no answer", "OSError"), ask(url + "short"))
check("a redirect ends the call", refused(ask(url + "elsewhere"), 502), ask(url + "elsewhere"))
check("pieces arrive one after the other", ask(url + "pieces", raw=True) == b"one two", ask(url + "pieces", raw=True))
check("bytes arrive as they are", ask(url + "bytes", raw=True) == b"\x00\x01", ask(url + "bytes", raw=True))
check("503 says when to try again", "Retry-After: 5" in wire(url, b"GET /away HTTP/1.0\r\n\r\n"), "")

form = {"Content-Type": "application/x-www-form-urlencoded"}
check("a web page's form is refused by a service that didn't ask for forms", refused(ask(url + "body", "POST", b"a=1", headers=form), 400), ask(url + "body", "POST", b"a=1", headers=form))
check("a service that takes forms reads one", ask(form_url + "body", "POST", b"a=1", headers=form, who=None) == {"got": {"a": "1"}}, "")

check("a request at the limit goes in", ask(url + "body", "POST", b'"' + b"x" * 999_998 + b'"', raw=True)[:6] == b'{\n "go', "")
longer = [ask(url + "body", "POST", b'"' + b"x" * many + b'"') for many in (1_000_001, 1_100_000, 3_000_000, 9_000_000)]
check("a longer one is refused, and its caller hears it", all(refused(one, 413) for one in longer), longer)
check("and the refusal says how long it may be", "413" in (got := wire(url, b"POST /body HTTP/1.0\r\nContent-Length: 1000001\r\n\r\n")) and "1000000 bytes" in got, got)
check("a service that takes more reads more", ask(long_url + "body", "POST", b'"' + b"x" * 2_000_000 + b'"', raw=True)[:6] == b'{\n "go', "")
for length in (b"-1", b"ten", b"1e3", b"99999999999999999999"):
    check(f"a length of {length.decode()} is refused", " 400 " in (got := wire(url, b"POST /body HTTP/1.0\r\nContent-Length: " + length + b"\r\n\r\n")), got)
second = b"GET /who HTTP/1.1\r\nHost: x\r\n\r\n"
for how, code in ((b"Transfer-Encoding: chunked", 411), (b"Content-Length: 3000001", 413)):
    got = wire(long_url, b"POST /body HTTP/1.1\r\nHost: x\r\n" + how + b"\r\n\r\n", second)
    check(f"a request can't hide behind one that is refused with {code}", f" {code} " in got and "ana" not in got and "Connection: close" in got, got)
two = wire(long_url, b"GET /who HTTP/1.1\r\nHost: x\r\n\r\n", b"GET /no HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
check("a connection that stays takes a second request", two.count("HTTP/1.1 ") == 2, two)

try:   # a port in the second place would once have passed for the certificates
    common.serve(answer, free())
    said = "it took the port"
except TypeError as error:
    said = str(error)
check("an option of the server goes by its name", "positional" in said, said)

openssl("ec", "-in", "ana-key.pem", "-pubout", "-out", "ana.pub")
name = sign(b"pay 10", str(HERE / "ana-key.pem"))
check("a signature holds for its own text alone", signed(b"pay 10", name, str(HERE / "ana.pub")) and not signed(b"pay 99", name, str(HERE / "ana.pub")))
check("no signature, or nonsense, doesn't hold", not signed(b"pay 10", None, str(HERE / "ana.pub")) and not signed(b"pay 10", "nonsense", str(HERE / "ana.pub")))
try:
    said = sign(b"pay 10", str(HERE / "no-such-key.pem"))
except OSError as error:
    said = error
check("without its key, a program sends no empty signature", isinstance(said, OSError), said)


def writes(n):
    try:
        for _ in range(300):
            common.keep(HERE / "busy.json", ["x" * 50_000] * (n % 2) + [n])
            json.loads((HERE / "busy.json").read_text())
    except (OSError, ValueError) as error:
        faults.append(type(error).__name__)


faults, crowd = [], [threading.Thread(target=writes, args=(n,)) for n in range(4)]
for one in crowd:
    one.start()
for one in crowd:
    one.join()
check("four requests that write the same state at once leave it whole", not faults, faults)
common.keep(HERE / "state.json", {"a": 1})
check("state is written in one move", json.loads((HERE / "state.json").read_text()) == {"a": 1} and not (HERE / "state.new").exists())


def shelf(call):
    """A store with three names, on pages that are shorter than they may be. Whoever asks for the same page again and again gets a refusal at last."""
    shelf.asked += 1
    if shelf.asked > 20:
        raise No(429, "that page again")
    if call.path == "/moved":
        return 307, b"", {"Location": shelf_url + "shelf/elsewhere"}
    if call.path == "/shelf/elsewhere":
        return b"somebody else's"
    names = ["a&b.json", "c.json", "d.json"]
    left = [n for n in names if n > max(call.query.get("start-after", ""), call.query.get("key-marker", ""))]
    return ("<ListBucketResult>" + "".join(f"<Version><Key>{html.escape(n)}</Key><VersionId>v1</VersionId></Version>" for n in left[:1]) + f"<IsTruncated>{str(len(left) > 1).lower()}</IsTruncated>"
            + f"<NextKeyMarker>{html.escape(left[0])}</NextKeyMarker></ListBucketResult>").encode()


shelf.asked = 0


class Shelf(s3.Store):
    trust, bucket = TRUST, "shelf"


shelf_url = start(shelf, known=False)
store = Shelf("lab", "key")
store.host = shelf_url.split("/")[2]
check("a store's list has every name, on short pages too, and as somebody gave it", store.names() == ["a&b.json", "c.json", "d.json"] == list(store.first()), (store.names(), store.first()))
check("a store that sends the caller on gets no second request", store.call("GET", "/moved")[0] == 307, store.call("GET", "/moved"))
(HERE / "lab/plane/__pycache__").mkdir(parents=True)
(HERE / "lab/plane/desk.py").write_text("print('hello')\n")
one = 'set -e; ROOT=$1 HERE=$2/lab L=$2/made; . "$1/parts/up.sh"; built() { ls "$L/build"; }; image desk'
got = subprocess.run(["bash", "-c", one, "-", str(Path(__file__).resolve().parent.parent), str(HERE)], capture_output=True, text=True)
check("a lab starts again after its tests have left a folder beside its programs", got.returncode == 0 and got.stdout.split() == ["common.py", "desk.py", "s3.py"], got.stdout + got.stderr)
subprocess.run(["rm", "-r", str(HERE)], check=True)
print(f"\n{count - len(bad)} of {count} checks hold")
sys.exit(bool(bad))
