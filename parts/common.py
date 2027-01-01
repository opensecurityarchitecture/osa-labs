"""What our own programs share: a server that knows who is calling, calls from one program to another, signatures and records. A lab's build puts this file beside the lab's programs."""

import base64
import contextlib
import http.client
import json
import os
import re
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

# This program's certificate and key: from the identity service, for a few minutes at a time, or else the ones that the lab made for it
PAIR = ("/run/id/svid.0.pem", "/run/id/svid.0.key") if os.path.isdir("/run/id") else ("/keys/me.pem", "/keys/me-key.pem")
LARGEST = 1_000_000   # bytes in one request. A program that takes more says so, and one that sends what can grow stays below it


class No(Exception):
    """A refusal, with its code and the reason."""

    def __init__(self, code, why):
        super().__init__(why)
        self.code, self.why = code, why


# An identity of its own
def fetch(folder="/run/id"):
    got = subprocess.run(["spire-agent", "api", "fetch", "x509", "-socketPath", "/run/spire/agent.sock", "-write", folder, "-silent"], capture_output=True, text=True)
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


# Calls from one program to another
class Stay(urllib.request.HTTPRedirectHandler):
    """An answer that sends the caller on to another address ends the call. The rules have looked at the first address alone."""

    def redirect_request(self, request, answer, code, words, headers, to):
        raise No(502, "that address sends the caller on to another one, and nobody has allowed that")


def program_call(url, method="GET", body=None, headers=None, raw=False, pair=PAIR, trust="/lab/trust.pem", wait=15):
    """Bytes go as they are, and anything else as JSON. With `raw` the answer comes back as bytes too. A refusal is an exception."""
    context = ssl.create_default_context(cafile=trust)
    if pair:
        context.load_cert_chain(*pair)
    data = body if isinstance(body, bytes) else json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(url, method=method, data=data, headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), Stay).open(request, timeout=wait) as answer:
            return answer.read() if raw else json.loads(answer.read() or b"{}")
    except urllib.error.HTTPError as error:
        text = error.read().decode(errors="replace")
        try:   # our own programs give the reason as {"why": ...}
            text = json.loads(text)["why"]
        except (ValueError, KeyError, TypeError):
            pass
        raise No(error.code, str(text)[:300]) from None
    except http.client.IncompleteRead:
        raise OSError("the answer stopped half way") from None


# The server
class Call:
    """One request. The certificate says who asks: a program, a computer or a person. A computer's certificate names its user, and doesn't speak for them."""

    def __init__(self, handler, body, forms=False):
        where, headers = urllib.parse.urlsplit(handler.path), handler.headers
        self.method, self.path, self.query = handler.command, where.path, dict(urllib.parse.parse_qsl(where.query))
        self.address = handler.client_address[0].removeprefix("::ffff:")
        shown = handler.connection.getpeercert() or {}
        names = shown.get("subjectAltName", ())
        self.name = next((v for part in shown.get("subject", ()) for k, v in part if k == "commonName"), None)
        self.issuer, self.serial = next((v for part in shown.get("issuer", ()) for k, v in part if k == "commonName"), None), shown.get("serialNumber")
        self.program = next((v.removeprefix("spiffe://osa.test/") for k, v in names if k == "URI"), None)
        self.device = next((v for k, v in names if k == "DNS" and v.endswith(".devices.osa.test")), None)
        self.person = None if self.program or self.device else self.name
        self.headers, self.raw, self.signature = headers, body, headers.get("X-Signature")
        self.token = (headers.get("Authorization") or "").removeprefix("Bearer ") or None
        self.cookies = dict(p.strip().split("=", 1) for p in (headers.get("Cookie") or "").split(";") if "=" in p)
        kind = headers.get("Content-Type") or ""
        self.form = forms and "x-www-form-urlencoded" in kind
        self.body = dict(urllib.parse.parse_qsl(body.decode())) if self.form else json.loads(body) if body and "octet-stream" not in kind else {}   # a file is in `raw` alone


def place(error):
    """Where in our own code it went wrong. The error's text stays out of the log, since it can hold what somebody typed."""
    ours = [step for step in traceback.extract_tb(error.__traceback__) if not step.filename.startswith((os.path.dirname(os.__file__), "<"))]
    return f"{type(error).__name__} in {os.path.basename(ours[-1].filename)}, line {ours[-1].lineno}" if ours else type(error).__name__


def refusal(error):
    """What the caller hears when a request fails. Whatever nobody meant as a refusal has its place in the log."""
    if isinstance(error, No):
        return error.code, {"why": error.why}
    print("error:", place(error), flush=True)
    if isinstance(error, (KeyError, ValueError, TypeError, IndexError, AttributeError)):
        return 400, {"why": "that isn't a request this service knows"}
    return (503, {"why": "a service this one needs doesn't answer"}) if isinstance(error, OSError) else (500, {"why": "something went wrong here"})


def packed(said):
    """An answer as bytes, or None for a generator, whose pieces go out one by one."""
    if hasattr(said, "__next__"):
        return None
    return b"" if said is None else said if isinstance(said, bytes) else said.encode() if isinstance(said, str) else json.dumps(said, indent=1).encode()


def serve(answer, *, pair=PAIR, callers="/lab/trust.pem", port=8443, known=True, forms=False, largest=LARGEST, wait=60, oldest=ssl.TLSVersion.TLSv1_2, stays=False, ready=None, call=Call):
    """`answer(call)` returns what goes back, alone or with a code and headers: bytes, text, anything else as JSON, or a generator whose pieces go out one by one. A refusal is an exception.

    A caller shows a certificate from `callers`. With `known` false nobody is asked for one, and with None it's up to the caller.
    `forms` lets a web page's form in, `largest` is the longest request in bytes, `stays` keeps a connection open for the next request, and `ready` is printed once the port is ours."""
    class Handler(BaseHTTPRequestHandler):
        timeout, protocol_version, still = wait, "HTTP/1.1" if stays else "HTTP/1.0", 0

        def text(self):
            """What came with the request. Whatever isn't read here could pass for the next request, so a refusal ends the connection."""
            length = self.headers.get("Content-Length") or "0"
            wrong = (411, "say how long the request is") if self.headers.get("Transfer-Encoding") else (400, "that isn't a length") if not re.fullmatch("[0-9]{1,18}", length) \
                else (413, f"that request is longer than the {largest} bytes that this service takes") if int(length) > largest else None
            if wrong:
                self.close_connection = True
                self.still = min(int(length), 20 * LARGEST) if wrong[0] == 413 else 0
                raise No(*wrong)
            return self.rfile.read(int(length))

        def hear_out(self):
            """After a refusal, whatever the caller is still sending. If the connection ended now, the caller wouldn't hear the refusal, and might try again for ever."""
            ends = time.monotonic() + 10
            self.connection.settimeout(2)
            with contextlib.suppress(OSError):
                while self.still > 0 and time.monotonic() < ends and (piece := self.rfile.read1(min(self.still, 65536))):
                    self.still -= len(piece)

        def handle_one(self):
            try:
                asks = call(self, self.text(), forms)
                if known and not (asks.person or asks.program or asks.device):   # a second lock. The first is the certificate, which the connection asks for
                    raise No(403, "this service answers nobody without a name")
                got = answer(asks)
                code, said, more = got if isinstance(got, tuple) else (200, got, {})
                data = packed(said)
            except Exception as error:
                code, said = refusal(error)
                more, data = {}, packed(said)
            sent = {"Content-Type": "application/octet-stream" if isinstance(said, bytes) else "application/json", "Cache-Control": "no-store", **({"Retry-After": "5"} if code == 503 else {}),
                    **({"Connection": "close"} if stays and self.close_connection else {}), **({} if data is None else {"Content-Length": str(len(data))}), **more}
            self.send_response(code)
            for name, value in sent.items():
                self.send_header(name, value)
            self.end_headers()
            if data is not None:
                self.wfile.write(data)
                return self.hear_out() if self.still else None
            self.close_connection = True   # no length was said, so the end of the connection is the end of the answer
            try:
                for piece in said:
                    self.wfile.write(piece)
            finally:
                said.close()
        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = handle_one

        def log_message(self, *_):
            pass

    class Server(ThreadingHTTPServer):
        daemon_threads, request_queue_size, address_family = True, 128, socket.AF_INET6   # which takes IPv4 as well

        def server_bind(self):   # without the search for this machine's name, which can take seconds
            socketserver.TCPServer.server_bind(self)
            self.server_name, self.server_port = "", port

        def get_request(self):   # the certificate changes every few minutes, so read it for each connection
            wire, address = self.socket.accept()
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(*pair)
            context.minimum_version = oldest
            if known is not False:
                for file in (callers,) if isinstance(callers, str) else callers:
                    context.load_verify_locations(file)
                context.verify_mode = ssl.CERT_REQUIRED if known else ssl.CERT_OPTIONAL
            return context.wrap_socket(wire, server_side=True, do_handshake_on_connect=False), address

        def handle_error(self, request, client_address):
            pass
    server = Server(("", port), Handler)
    if ready:
        print(ready, flush=True)
    server.serve_forever()


# Signatures: ECDSA, in base64. OpenSSL makes and checks them, so a key stays in its file
def sign(data, key):
    done = subprocess.run(["openssl", "dgst", "-sha384", "-sign", key], input=data, capture_output=True)
    if done.returncode:   # an empty signature would go out as if it were one
        raise OSError("nothing could be signed with that key")
    return base64.b64encode(done.stdout).decode()


def signed(data, signature, public):
    with tempfile.NamedTemporaryFile() as file:
        try:
            file.write(base64.b64decode(signature or ""))
        except ValueError:
            return False
        file.flush()
        return subprocess.run(["openssl", "dgst", "-sha384", "-verify", public, "-signature", file.name], input=data, capture_output=True).returncode == 0


# Records and state
def stamp(when=None):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(when))


writing = threading.Lock()


def note(file, **what):
    with writing, open(file, "a") as log:
        log.write(json.dumps({"time": stamp(), **what}) + "\n")


def load(path, otherwise):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return otherwise


def keep(path, data):
    """In place, so that a program that stops half way leaves the old text. One at a time, or two requests would write into the same new file."""
    with writing:
        new = Path(path).with_suffix(".new")
        new.write_text(json.dumps(data, indent=1))
        new.rename(path)
