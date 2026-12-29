"""What the programs of this lab share: an identity of their own, calls between programs, and a server that knows who is calling."""

import json
import os
import ssl
import subprocess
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


def still_connected():
    """A program beside another shares its network. When that one starts again, this one is left with a network that leads nowhere, so it stops, and starts again in the new one."""
    while True:
        time.sleep(3)
        if set(os.listdir("/sys/class/net")) <= {"lo"}:
            print("the network of this machine is gone", flush=True)
            os._exit(1)


def keep_fresh():
    """Waits for the first identity, and then renews it each minute."""
    threading.Thread(target=still_connected, daemon=True).start()
    while not fetch():
        time.sleep(2)
    threading.Thread(target=lambda: [time.sleep(60) or fetch() for _ in iter(int, 1)], daemon=True).start()


def program_call(url, method="GET", body=None, timeout=15):
    """A call from one program to another, each with its own certificate."""
    context = ssl.create_default_context(cafile="/lab/trust.pem")
    context.load_cert_chain(*PAIR)
    request = urllib.request.Request(url, method=method, data=json.dumps(body).encode() if body is not None else None, headers={"Content-Type": "application/scim+json"})
    try:
        with urllib.request.urlopen(request, context=context, timeout=timeout) as answer:
            return json.loads(answer.read() or b"{}")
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
        self.device = next((v for k, v in shown.get("subjectAltName", ()) if k == "DNS" and v.endswith(".devices.osa.test")), None)
        self.serial = shown.get("serialNumber")
        self.person = None if self.program or self.device else next((v for part in shown.get("subject", ()) for k, v in part if k == "commonName"), None)   # a computer's certificate names its user, and doesn't speak for them
        self.headers = handler.headers
        self.cookies = dict(p.strip().split("=", 1) for p in (handler.headers.get("Cookie") or "").split(";") if "=" in p)
        self.bearer = (handler.headers.get("Authorization") or "").removeprefix("Bearer ") or None
        kind = handler.headers.get("Content-Type") or ""
        self.body = dict(urllib.parse.parse_qsl(body.decode())) if "form-urlencoded" in kind else json.loads(body) if body else {}


def serve(answer, pair=PAIR, callers="/lab/identity-root.pem", port=8443):
    """`answer(call)` returns what goes back, alone or with a code and headers. A refusal is an exception. A generator's pieces go out one by one, until it ends."""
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
                print("error:", type(error).__name__, error, flush=True)
                code, said = 400, {"why": "that isn't a request this service knows"}
            except OSError as error:
                print("error:", type(error).__name__, error, flush=True)
                code, said = 503, {"why": "a service this one needs doesn't answer"}
            flows = hasattr(said, "__next__")
            data = b"" if flows else said.encode() if isinstance(said, str) else json.dumps(said, indent=1).encode() if said is not None else b""
            self.send_response(code)
            for name, value in {"Content-Type": "application/json", **({} if flows else {"Content-Length": str(len(data))}), "Cache-Control": "no-store", **more}.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(data)
            if flows:   # no length was said, so the end of the connection is the end of the answer
                try:
                    for piece in said:
                        self.wfile.write(piece)
                finally:
                    said.close()
        do_GET = do_POST = do_PATCH = do_DELETE = handle_one

        def log_message(self, *_):
            pass

    class Server(ThreadingHTTPServer):
        daemon_threads = True

        def get_request(self):   # the certificate changes every few minutes, so read it for each connection
            wire, address = self.socket.accept()
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(*pair)
            context.load_verify_locations(callers)
            context.verify_mode = ssl.CERT_OPTIONAL   # programs show a certificate. People show what the sign-in service gave them
            wire.settimeout(10)
            return context.wrap_socket(wire, server_side=True, do_handshake_on_connect=False), address

        def handle_error(self, request, client_address):
            pass
    Server(("", port), Handler).serve_forever()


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
