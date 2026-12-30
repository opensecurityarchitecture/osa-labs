"""What the programs of SP-047 share: calls between programs, a server that knows who is calling, and tokens that the session manager has signed."""

import base64
import json
import os
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAIR = ("/keys/me.pem", "/keys/me-key.pem")


class No(Exception):
    """A refusal, with its code and the reason."""

    def __init__(self, code, why):
        super().__init__(why)
        self.code, self.why = code, why


def still_connected():
    """A program beside another shares its network. When that one starts again, this one is left with a network that leads nowhere, so it stops, and starts again in the new one."""
    while True:
        time.sleep(3)
        if set(os.listdir("/sys/class/net")) <= {"lo"}:
            print("the network of this machine is gone", flush=True)
            os._exit(1)


def by_key(*words, data):
    """OpenSSL signs or checks a text. The key stays in its file."""
    with tempfile.NamedTemporaryFile() as sig:
        if words[0] == "-verify":
            sig.write(words[2]); sig.flush(); words = (*words[:2], "-signature", sig.name)
        return subprocess.run(["openssl", "dgst", "-sha256", *words], input=data, capture_output=True)


def sign(data, key):
    return base64.b64encode(by_key("-sign", key, data=data).stdout).decode()


def signed(data, signature, key):
    try:
        return by_key("-verify", key, base64.b64decode(signature or ""), data=data).returncode == 0
    except ValueError:
        return False


def make_pass(key, **says):
    body = base64.urlsafe_b64encode(json.dumps(says).encode()).decode()
    return f"{body}.{sign(body.encode(), key)}"


def read_pass(text, key):
    """What a pass says, once its signature and its end are checked. Without a good one the call ends here."""
    body, _, signature = (text or "").removeprefix("Bearer ").partition(".")
    if not body or not signed(body.encode(), signature, key):
        raise No(401, "that isn't a token of the session manager")
    says = json.loads(base64.urlsafe_b64decode(body))
    if says["ends"] < time.time():
        raise No(401, "this token has ended")
    return says


class Stay(urllib.request.HTTPRedirectHandler):
    """An answer that sends the caller on to another address ends the call. The policy has looked at the first address alone."""

    def redirect_request(self, request, answer, code, words, headers, to):
        raise No(502, "that address sends the caller on to another one, and nobody has allowed that")


def program_call(url, method="GET", body=None, headers=None, raw=False, pair=PAIR, trust="/lab/trust.pem", wait=15):
    """A call from one program to another, each with its own certificate."""
    context = ssl.create_default_context(cafile=trust)
    if pair:
        context.load_cert_chain(*pair)
    request = urllib.request.Request(url, method=method, data=body if isinstance(body, bytes) else json.dumps(body).encode() if body is not None else None, headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), Stay).open(request, timeout=wait) as answer:
            return answer.read() if raw else json.loads(answer.read() or b"{}")
    except urllib.error.HTTPError as error:
        text = error.read().decode(errors="replace")
        try:   # a program of this lab gives its reason as {"why": ...}
            text = json.loads(text)["why"]
        except (ValueError, KeyError, TypeError):
            pass
        raise No(error.code, str(text)[:300]) from None


class Call:
    """One request, as the programs of this lab see it."""

    def __init__(self, handler, body):
        where = urllib.parse.urlsplit(handler.path)
        self.method, self.path, self.address = handler.command, where.path, handler.client_address[0].removeprefix("::ffff:")
        self.query = dict(urllib.parse.parse_qsl(where.query))
        shown = handler.connection.getpeercert() or {}
        self.person = next((v for part in shown.get("subject", ()) for k, v in part if k == "commonName"), None)
        self.issuer = next((v for part in shown.get("issuer", ()) for k, v in part if k == "commonName"), None)
        self.signature, self.token, self.raw = handler.headers.get("X-Signature"), handler.headers.get("Authorization"), body
        self.body = json.loads(body) if body else {}


def serve(answer, pair=PAIR, callers="/lab/trust.pem", port=8443, known=True):
    """`answer(call)` returns what goes back, alone or with a code and headers. A refusal is an exception. With `known` false nobody is asked for a certificate, and with None it's up to the caller."""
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
            data = said if isinstance(said, bytes) else said.encode() if isinstance(said, str) else json.dumps(said, indent=1).encode() if said is not None else b""
            self.send_response(code)
            for name, value in {"Content-Type": "application/json", "Content-Length": str(len(data)), "Cache-Control": "no-store", **more}.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(data)
        do_GET = do_POST = do_PUT = do_DELETE = handle_one

        def log_message(self, *_):
            pass

    class Server(ThreadingHTTPServer):
        daemon_threads, address_family = True, socket.AF_INET6   # which takes IPv4 as well

        def server_bind(self):   # without the search for this machine's name, which takes seconds on the firewall's network
            socketserver.TCPServer.server_bind(self)
            self.server_name, self.server_port = "", port

        def get_request(self):   # the certificate changes every few minutes, so read it for each connection
            wire, address = self.socket.accept()
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(*pair)
            if known is not False:
                context.load_verify_locations(callers)
                context.verify_mode = ssl.CERT_REQUIRED if known else ssl.CERT_OPTIONAL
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
