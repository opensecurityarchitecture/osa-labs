"""What the programs of SP-056 share: calls over mutual TLS, a server that knows who is calling, and messages that reach a phone without the company's sign-in."""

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
from pathlib import Path

ME = ("/keys/me.pem", "/keys/me-key.pem")


class No(Exception):
    """A refusal, with its code and the reason."""

    def __init__(self, code, why):
        super().__init__(why)
        self.code, self.why = code, why


def fetch(url, method="GET", body=None, headers=None, timeout=30, ca="/lab/recovery-ca.pem", pair=ME):
    """One call, closed when it has its answer. Each side shows a certificate of the recovery authority, which isn't the company's."""
    context = ssl.create_default_context(cafile=ca)
    if pair:
        context.load_cert_chain(*pair)
    data = body if isinstance(body, bytes) else json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(url, method=method, data=data, headers={"Content-Type": "application/octet-stream" if isinstance(body, bytes) else "application/json", "Connection": "close", **(headers or {})})
    try:
        with urllib.request.urlopen(request, context=context, timeout=timeout) as answer:
            return answer.read()
    except urllib.error.HTTPError as error:
        text = error.read().decode(errors="replace")
        try:
            text = json.loads(text)["why"]
        except (ValueError, KeyError, TypeError):
            pass
        raise No(error.code, str(text)[:400]) from None


def call(url, method="GET", body=None, **more):
    return json.loads(fetch(url, method, body, **more) or b"{}")


class Call:
    """One request. The certificate says who asks: a person of the recovery team, or a program."""

    def __init__(self, handler, body):
        where = urllib.parse.urlsplit(handler.path)
        self.method, self.path, self.address = handler.command, urllib.parse.unquote(where.path), handler.client_address[0]
        self.query, self.raw = dict(urllib.parse.parse_qsl(where.query)), body
        shown = handler.connection.getpeercert() or {}
        name = next((v for part in shown.get("subject", ()) for k, v in part if k == "commonName"), "")
        self.person, self.program = (name, None) if not name.endswith(".osa.test") else (None, name.removesuffix(".osa.test"))
        self.body = json.loads(body) if body and handler.headers.get("Content-Type") == "application/json" else {}


def serve(answer, port=8443):
    """`answer(call)` returns what goes back: bytes as they are, anything else as JSON. A refusal is an exception."""
    class Handler(BaseHTTPRequestHandler):
        timeout = 120

        def handle_one(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            try:
                code, said = 200, answer(Call(self, body))
            except No as no:
                code, said = no.code, {"why": no.why}
            except (KeyError, ValueError, TypeError, IndexError) as error:
                print("error:", type(error).__name__, error, flush=True)
                code, said = 400, {"why": "that isn't a request this service knows"}
            except OSError as error:
                print("error:", type(error).__name__, error, flush=True)
                code, said = 503, {"why": f"a service this one needs doesn't answer: {str(error)[:120]}"}
            data = said if isinstance(said, bytes) else json.dumps(said, indent=1).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/octet-stream" if isinstance(said, bytes) else "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        do_GET = do_POST = do_PUT = handle_one

        def log_message(self, *_):
            pass

    class Server(ThreadingHTTPServer):
        daemon_threads = True

        def get_request(self):
            wire, address = self.socket.accept()
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(*ME)
            context.minimum_version = ssl.TLSVersion.TLSv1_3
            context.load_verify_locations("/lab/recovery-ca.pem")
            context.verify_mode = ssl.CERT_REQUIRED
            wire.settimeout(20)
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


def alert(kind, says, **about):
    """To the phones of the recovery team. This route has no part of the company in it: no sign-in, no mail and no chat."""
    print("alert:", kind, "|", says, flush=True)
    for phone in Path("/phones").iterdir():
        note(phone / "alerts.jsonl", alert=kind, says=says, **about)


def sums(folder):
    import hashlib
    return {str(p.relative_to(folder)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(Path(folder).rglob("*")) if p.is_file()}


def command(*words, stdin=None, env=None, timeout=600, cwd=None):
    got = subprocess.run(words, input=stdin, capture_output=True, text=not isinstance(stdin, bytes), env={**os.environ, **(env or {})}, timeout=timeout, cwd=cwd)
    if got.returncode:
        said = got.stderr if isinstance(got.stderr, str) else got.stderr.decode(errors="replace")
        raise No(500, f"{words[0]} {words[1] if len(words) > 1 else ''}: {said.strip()[-300:]}")
    return got.stdout
