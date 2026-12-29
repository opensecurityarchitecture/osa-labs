"""The ledger: a front end that people reach over HTTPS. It asks who they are, and it alone talks to the database, with a certificate and an account of its own."""

import hmac
import html
import socket
import ssl
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pg8000.native

from common import PAIR, keep_fresh

SIGN_IN = """<!doctype html><title>Ledger</title><h1>Sign in to the ledger</h1>
<form method="post"><label>Name <input name="who"></label> <label>Password <input name="password" type="password"></label> <button>Sign in</button></form>"""


def entries():
    context = ssl.create_default_context(cafile="/lab/ca.pem")
    context.load_cert_chain(*PAIR)
    with pg8000.native.Connection("ledger", host="ledger-db.osa.test", database="ledger", ssl_context=context, timeout=5) as db:
        return db.run("SELECT day, what, amount FROM entries ORDER BY day")


class Page(BaseHTTPRequestHandler):
    timeout = 20

    def give(self, code, text):
        data = text.encode()
        self.send_response(code)
        for name, value in (("Content-Type", "text/html; charset=utf-8"), ("Content-Length", str(len(data))), ("Cache-Control", "no-store")):
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.give(200, SIGN_IN)

    def do_POST(self):
        form = dict(urllib.parse.parse_qsl(self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 4096)).decode(errors="replace")))
        if form.get("who") != "ana" or not hmac.compare_digest(form.get("password", ""), Path("/secret/ana").read_text().strip()):
            time.sleep(0.5)
            return self.give(403, SIGN_IN)
        try:
            rows = entries()
        except (OSError, pg8000.exceptions.Error) as error:
            print("error:", type(error).__name__, str(error)[:160], flush=True)
            return self.give(503, "<h1>The ledger's database doesn't answer</h1>")
        self.give(200, "<h1>Ledger</h1><p>%d entries</p><ul>%s</ul>" % (len(rows), "".join(f"<li>{d} {html.escape(w)} {a}</li>" for d, w, a in rows)))

    def log_message(self, *_):
        pass


class Server(ThreadingHTTPServer):
    daemon_threads, address_family = True, socket.AF_INET6   # which takes IPv4 as well

    def handle_error(self, request, client_address):
        pass


def machine():
    """The same small services that every machine of the lab has: an administration port, for one."""
    import machine as services
    services.listen(22)


keep_fresh()
threading.Thread(target=machine, daemon=True).start()
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain("/keys/ledger.pem", "/keys/ledger-key.pem")
server = Server(("", 8443), Page)
server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
print("ledger is ready", flush=True)
server.serve_forever()
