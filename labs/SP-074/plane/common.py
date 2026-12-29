"""What the programs of SP-074 share: calls between them over mutual TLS, a server that knows who is calling, and records that wait when the log is away."""

import json
import os
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ME = ("/keys/me.pem", "/keys/me-key.pem")
SITES = ("north", "south")
COPIES = ("north-a", "north-b", "south-a", "south-b")
DATABASES = {"north-a": "north", "north-b": "north", "south": "south"}
used = {}   # every host that this program called, and whether the last call got an answer


class No(Exception):
    """A refusal, with its code and the reason."""

    def __init__(self, code, why):
        super().__init__(why)
        self.code, self.why = code, why


def call(url, method="GET", body=None, headers=None, timeout=4, pair=ME):
    """A call from one program to another. Each shows its own certificate."""
    host = urllib.parse.urlsplit(url).hostname
    context = ssl.create_default_context(cafile="/lab/trust.pem")
    if pair:
        context.load_cert_chain(*pair)
    data = body if isinstance(body, bytes) else json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(url, method=method, data=data, headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(request, context=context, timeout=timeout) as answer:
            used[host] = True
            text = answer.read()
            try:
                return json.loads(text or b"{}")
            except ValueError:   # Patroni answers in plain words here and there
                return {"said": text.decode(errors="replace")}
    except urllib.error.HTTPError as error:
        used[host] = True
        raise No(error.code, error.read().decode(errors="replace")[:300]) from None
    except (OSError, socket.timeout):
        used[host] = False
        raise


class Call:
    """One request, as the programs of this lab see it. The certificate says who asks: a person, or a program of the two sites."""

    def __init__(self, handler, body):
        where = urllib.parse.urlsplit(handler.path)
        self.method, self.path, self.address = handler.command, where.path, handler.client_address[0]
        self.query = dict(urllib.parse.parse_qsl(where.query))
        shown = handler.connection.getpeercert() or {}
        name = next((v for part in shown.get("subject", ()) for k, v in part if k == "commonName"), None)
        issuer = next((v for part in shown.get("issuer", ()) for k, v in part if k == "commonName"), None)
        self.person = name if issuer == "lab CA" else None
        self.program = name if issuer == "sites CA" else None
        self.client = handler.headers.get("X-Client") if self.program == "director" else self.address
        self.token = (handler.headers.get("Authorization") or "").removeprefix("Bearer ")
        self.body = json.loads(body) if body else {}


def serve(answer, port=8443, ask=True):
    """`answer(call)` returns what goes back, alone or with a code and headers. A refusal is an exception."""
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 30

        def handle_one(self):
            body, more = self.rfile.read(int(self.headers.get("Content-Length") or 0)), {}
            try:
                got = answer(Call(self, body))
                code, said, more = got if isinstance(got, tuple) else (200, got, {})
            except No as no:
                code, said, more = no.code, {"why": no.why}, {"Retry-After": "5"} if no.code == 503 else {}
            except (KeyError, ValueError, TypeError, IndexError) as error:
                print("error:", type(error).__name__, error, flush=True)
                code, said = 400, {"why": "that isn't a request this service knows"}
            except OSError as error:
                print("error:", type(error).__name__, error, flush=True)
                code, said, more = 503, {"why": "a service this one needs doesn't answer"}, {"Retry-After": "5"}
            data = json.dumps(said, indent=1).encode()
            self.send_response(code)
            for name, value in {"Content-Type": "application/json", "Content-Length": str(len(data)), "Cache-Control": "no-store", **more}.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(data)
        do_GET = do_POST = handle_one

        def log_message(self, *_):
            pass

    class Server(ThreadingHTTPServer):
        daemon_threads = True
        request_queue_size = 128

        def get_request(self):
            wire, address = self.socket.accept()
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(*ME)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            if ask:
                context.load_verify_locations("/lab/trust.pem")
                context.verify_mode = ssl.CERT_REQUIRED
            wire.settimeout(10)
            return context.wrap_socket(wire, server_side=True, do_handshake_on_connect=False), address

        def handle_error(self, request, client_address):
            pass
    Server(("", port), Handler).serve_forever()


def stamp(when=None):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(when))


def keep(path, data):
    """In place, so that a program that stops half way leaves the old text."""
    new = Path(path).with_suffix(".new")
    new.write_text(json.dumps(data, indent=1))
    new.rename(path)


def load(path, otherwise):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return otherwise


writing = threading.Lock()


def note(file, **what):
    with writing, open(file, "a") as log:
        log.write(json.dumps({"time": stamp(), **what}) + "\n")


class Records:
    """What this program did, for the log outside both sites. While the log is away, the records wait here on disk and nothing stops."""

    def __init__(self, source, folder="/spool"):
        self.source, self.file, self.lock = source, Path(folder) / "waiting.json", threading.Lock()
        self.waiting = load(self.file, [])
        threading.Thread(target=self.send, daemon=True).start()

    def tell(self, what, **about):
        with self.lock:
            self.waiting.append({"time": stamp(), "source": self.source, "what": what, **about})
            keep(self.file, self.waiting)

    def send(self):
        while True:
            time.sleep(0.5)
            batch = self.waiting[:200]
            if not batch:
                continue
            try:
                call("https://site-log.osa.test:8443/records", "POST", batch)
            except (No, OSError):
                continue
            with self.lock:
                self.waiting = self.waiting[len(batch):]
                keep(self.file, self.waiting)


def signed(text, signature, public):
    """An ECDSA signature over this text, made with a person's move key."""
    with tempfile.NamedTemporaryFile() as file:
        try:
            file.write(bytes.fromhex(signature or ""))
        except ValueError:
            return False
        file.flush()
        return subprocess.run(["openssl", "dgst", "-sha384", "-verify", public, "-signature", file.name], input=text.encode(), capture_output=True).returncode == 0


def sign(text, key):
    return subprocess.run(["openssl", "dgst", "-sha384", "-sign", key], input=text.encode(), capture_output=True, check=True).stdout.hex()


def order_text(order):
    """What a person signs. Every field that matters is in it, so a signature can't be used for another move."""
    return "|".join(str(order[k]) for k in ("number", "to", "kind", "asked", "why"))


def member(name):
    return f"https://bookings-db-{name}.osa.test:8008"


def cluster(ask=("south", "north-a", "north-b")):
    """The databases as Patroni sees them, from the first node that answers. The lease members decide what every node says."""
    for name in ask:
        try:
            got = call(f"{member(name)}/cluster", timeout=3)
        except (No, OSError):
            continue
        return {m["name"]: m for m in got["members"]}
    return {}


def leader(view):
    return next((n for n, m in view.items() if m["role"] in ("leader", "primary", "master") and m["state"] == "running"), None)


SITE, COPY = os.environ.get("SITE", ""), os.environ.get("COPY", "")
