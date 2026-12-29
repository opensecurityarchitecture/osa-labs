"""What the programs of SP-026 share: an identity of their own, calls between programs, a server that knows who is calling, the key service, and how to know a card number."""

import base64
import json
import re
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAIR = ("/run/id/svid.0.pem", "/run/id/svid.0.key")


class No(Exception):
    """A refusal, with its code and the reason."""

    def __init__(self, code, why):
        super().__init__(why)
        self.code, self.why = code, why


def fetch():
    got = subprocess.run(["spire-agent", "api", "fetch", "x509", "-socketPath", "/run/spire/agent.sock", "-write", "/run/id", "-silent"], capture_output=True, text=True)
    if got.returncode:
        print("no identity:", (got.stdout + got.stderr).strip()[-140:], flush=True)
    return got.returncode == 0


def keep_fresh():
    """Waits for the first identity, and then renews it each minute."""
    while not fetch():
        time.sleep(2)
    threading.Thread(target=lambda: [time.sleep(60) or fetch() for _ in iter(int, 1)], daemon=True).start()


def program_call(url, method="GET", body=None, headers=None, raw=False, pair=PAIR, trust="/lab/trust.pem"):
    """A call from one program to another, each with its own certificate."""
    context = ssl.create_default_context(cafile=trust)
    if pair:
        context.load_cert_chain(*pair)
    request = urllib.request.Request(url, method=method, data=body if isinstance(body, bytes) else json.dumps(body).encode() if body is not None else None, headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(request, context=context, timeout=15) as answer:
            return answer.read() if raw else json.loads(answer.read() or b"{}")
    except urllib.error.HTTPError as error:
        raise No(error.code, error.read().decode(errors="replace")[:300]) from None


class Call:
    """One request, as the programs of this lab see it."""

    def __init__(self, handler, body):
        where = urllib.parse.urlsplit(handler.path)
        self.method, self.path, self.address = handler.command, where.path, handler.client_address[0]
        self.query = dict(urllib.parse.parse_qsl(where.query))
        shown = handler.connection.getpeercert() or {}
        self.program = next((v.removeprefix("spiffe://osa.test/") for k, v in shown.get("subjectAltName", ()) if k == "URI"), None)
        self.person = None if self.program else next((v for part in shown.get("subject", ()) for k, v in part if k == "commonName"), None)
        self.issuer = next((v for part in shown.get("issuer", ()) for k, v in part if k == "commonName"), None)
        self.signature, self.raw = handler.headers.get("X-Signature"), body
        self.origin = handler.headers.get("Origin")
        self.form = "x-www-form-urlencoded" in (handler.headers.get("Content-Type") or "")
        self.body = dict(urllib.parse.parse_qsl(body.decode())) if self.form else json.loads(body) if body else {}


def serve(answer, pair=PAIR, callers="/lab/trust.pem", port=8443):
    """`answer(call)` returns what goes back, alone or with a code and headers. A refusal is an exception."""
    class Handler(BaseHTTPRequestHandler):
        timeout = 60

        def handle_one(self):
            body, more = self.rfile.read(int(self.headers.get("Content-Length") or 0)), {}
            try:
                got = answer(Call(self, body))
                code, said, more = got if isinstance(got, tuple) else (200, got, {})
            except No as no:
                code, said = no.code, {"why": no.why}
            except (KeyError, ValueError, TypeError, IndexError) as error:
                print("error:", type(error).__name__, flush=True)   # its text could hold a card number
                code, said = 400, {"why": "that isn't a request this service knows"}
            except OSError as error:
                print("error:", type(error).__name__, flush=True)
                code, said = 503, {"why": "a service this one needs doesn't answer"}
            data = said.encode() if isinstance(said, str) else json.dumps(said, indent=1).encode() if said is not None else b""
            self.send_response(code)
            for name, value in {"Content-Type": "application/json", "Content-Length": str(len(data)), "Cache-Control": "no-store", **more}.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(data)
        do_GET = do_POST = do_PUT = do_DELETE = handle_one

        def log_message(self, *_):
            pass

    class Server(ThreadingHTTPServer):
        daemon_threads = True

        def get_request(self):   # the certificate changes every few minutes, so read it for each connection
            wire, address = self.socket.accept()
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(*pair)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            if callers:   # a page for customers asks for no certificate
                context.load_verify_locations(callers)
                context.verify_mode = ssl.CERT_REQUIRED
            wire.settimeout(10)
            return context.wrap_socket(wire, server_side=True, do_handshake_on_connect=False), address

        def handle_error(self, request, client_address):
            pass
    Server(("", port), Handler).serve_forever()


def signed(data, signature, public):
    """An ECDSA signature over these bytes, in base64."""
    with tempfile.NamedTemporaryFile() as file:
        try:
            file.write(base64.b64decode(signature or ""))
        except ValueError:
            return False
        file.flush()
        return subprocess.run(["openssl", "dgst", "-sha384", "-verify", public, "-signature", file.name], input=data, capture_output=True).returncode == 0


def sign(data, key):
    return base64.b64encode(subprocess.run(["openssl", "dgst", "-sha384", "-sign", key], input=data, capture_output=True, check=True).stdout).decode()


def stamp(when=None):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(when))


writing = threading.Lock()


def note(file, **what):
    with writing, open(file, "a") as log:
        log.write(json.dumps({"time": stamp(), **what}) + "\n")


def keep(path, data):
    """In place, so that a program that stops half way leaves the old text."""
    new = path.with_suffix(".new")
    new.write_text(json.dumps(data, indent=1))
    new.rename(path)


def tell(what, **about):
    """One record for the card log. No caller passes a card number here, and the log refuses a record that holds one."""
    waiting.append({"time": stamp(), "what": what, **about})


waiting = []


def send_records():
    while True:
        while waiting:
            try:
                program_call("https://card-log.osa.test:8443/records", "POST", waiting[0])
                waiting.pop(0)
            except No as no:   # the log won't have this one, and the next one still goes
                print("a record was refused:", no.why, flush=True)
                waiting.pop(0)
            except OSError:   # they wait here until the log answers
                break
        time.sleep(0.5)


class Keys:
    """An area of the key service, signed in with this program's own identity."""

    def __init__(self, area):
        self.at, self.token, self.until = f"https://keys.osa.test:8200/v1/{area}/", None, 0

    def __call__(self, path, body=None):
        if time.time() > self.until:
            got = program_call(f"{self.at}auth/cert/login", "POST", {})["auth"]
            self.token, self.until = got["client_token"], time.time() + got["lease_duration"] / 2
        return program_call(self.at + path, "GET" if body is None else "POST", body, {"X-Vault-Token": self.token})


# The first digits of the card schemes that this lab's test numbers belong to, and the ways to write a card: in one piece, in fours, or as 4-6-5 for a card that starts with 34 or 37.
# Numbers that only stand in a row, such as a version and a date, are no card. Neither is part of a UUID, such as 26528788-9870-5542-a04f-..., or the serial number of a certificate
CARD = re.compile(r"(?<![0-9A-Za-z.])(?<![0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-)(?<!serial )(?:(?:4\d{3}|5[1-5]\d{2}|2[2-7]\d{2}|6011)([ -]?)\d{4}\1\d{4}\1\d{4}(?:\1\d{3})?|3[47]\d{2}([ -]?)\d{6}\2\d{5})(?![0-9A-Za-z]|-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12})")


def luhn(number):
    """The check digit that every card number ends in."""
    digits = [int(d) for d in reversed(number)]
    return (sum(digits[::2]) + sum(sum(divmod(2 * d, 10)) for d in digits[1::2])) % 10 == 0


def card_numbers(text):
    """Every card number in a text, as digits alone."""
    found, at = [], 0
    while m := CARD.search(text, at):
        digits = re.sub(r"\D", "", m[0])
        got = next((n for n in (digits, digits[:16]) if luhn(n) and (len(n) == len(digits) or m[1])), None)   # three digits after a card in fours can be its security code
        found += [got] if got else []
        at = m.end() if got else m.start() + 1   # a card can begin right behind a number that isn't one
    return found
