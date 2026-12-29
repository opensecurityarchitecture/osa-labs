"""What stands in for the internet: a supplier's site, a site that nobody approved, a site with an expired certificate, and the supplier's mail server."""

import json
import socketserver
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

LOG = Path("/log/internet.jsonl")
EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"   # in two parts, so that this file isn't the test file


def note(**about):
    with LOG.open("a") as file:
        file.write(json.dumps({"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **about}) + "\n")


class Site(BaseHTTPRequestHandler):
    timeout = 20

    def log_message(self, *_):
        pass

    def do_GET(self):
        host = self.headers.get("Host", "").split(":")[0]
        note(site=host, path=self.path[:80], came_from=self.client_address[0])
        page = (EICAR if self.path == "/eicar.txt" else f"This is {host}").encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(page)))
        self.end_headers()
        self.wfile.write(page)


class Mail(socketserver.StreamRequestHandler):
    timeout = 30

    def handle(self):
        def say(line):
            self.wfile.write(line.encode() + b"\r\n")
        say("220 mail.supplier.test")
        letter = {"came_from": self.client_address[0]}
        while line := self.rfile.readline(2000).decode(errors="replace").strip():
            word = line.upper()
            if word.startswith(("MAIL FROM", "RCPT TO")):
                letter[word.split()[0].lower()] = line.split(":", 1)[1].split()[0]
                say("250 OK")
            elif word == "DATA":
                say("354 go on")
                text = []
                while (part := self.rfile.readline(2000).decode(errors="replace").rstrip("\r\n")) != ".":
                    text.append(part)
                note(mail=letter, lines=len(text))
                say("250 OK")
            elif word == "QUIT":
                return say("221 bye")
            else:
                say("250 mail.supplier.test")


def certificate(name):
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(f"/keys/{name}.pem", f"/keys/{name}-key.pem")
    return context


by_name = {name: certificate(name) for name in ("supplier.test", "unlisted.test", "expired.test", "broken.test")}
first = by_name["unlisted.test"]
first.sni_callback = lambda connection, name, _: setattr(connection, "context", by_name.get(name, first))
web = ThreadingHTTPServer(("0.0.0.0", 443), Site)
web.socket = first.wrap_socket(web.socket, server_side=True, do_handshake_on_connect=False)
socketserver.ThreadingTCPServer.allow_reuse_address = True
threading.Thread(target=socketserver.ThreadingTCPServer(("0.0.0.0", 25), Mail).serve_forever, daemon=True).start()
print("internet is ready", flush=True)
web.serve_forever()
