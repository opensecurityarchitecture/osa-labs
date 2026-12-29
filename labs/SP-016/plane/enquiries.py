"""The internal application: takes an enquiry from the web, with a file. It answers one caller, the reverse proxy in the DMZ, and knows it by its certificate's fingerprint."""

import hashlib
import html
import json
import socket
import ssl
import time
from email.parser import BytesParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

LOG, ACCEPT = Path("/evidence/enquiries.jsonl"), Path("/accept/front")
FORM = """<!doctype html><html lang="en"><title>Ask us</title><h1>Ask us</h1><form method="post" action="/enquiries" enctype="multipart/form-data">
<p><label>Your question <input name="question" maxlength="500"></label></p><p><label>A file <input type="file" name="file"></label></p><p><button>Send</button></p></form></html>"""


def note(**about):
    with LOG.open("a") as file:
        file.write(json.dumps({"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), **about}) + "\n")


class Desk(BaseHTTPRequestHandler):
    server_version, sys_version, timeout = "enquiries", "", 20

    def log_message(self, *_):
        pass

    def known(self):
        """Read for each request, so a certificate that was replaced stops working at once and not when it ends."""
        shown = hashlib.sha256(self.connection.getpeercert(True) or b"").hexdigest()
        if shown in ACCEPT.read_text().split():
            return True
        note(refused="a certificate that isn't the proxy's", shown=shown[:16], address=self.client_address[0].removeprefix("::ffff:"))
        self.give(403, "This application answers the reverse proxy alone")

    def give(self, code, text):
        page = text if text.startswith("<!") else f"<!doctype html><title>Ask us</title><p>{html.escape(text)}</p>"
        self.send_response(code)
        for name, value in {"Content-Type": "text/html; charset=utf-8", "Content-Length": str(len(page.encode())), "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(page.encode())

    def do_GET(self):
        if self.known():
            self.give(200, FORM) if self.path == "/" else self.give(404, "There's no such page")

    def do_POST(self):
        size = int(self.headers.get("Content-Length") or 0)
        if not self.known():
            return
        if self.path != "/enquiries" or not 0 < size <= 1_000_000:
            return self.give(400, "Send a question of up to 500 characters, and a file of up to 1 MB")
        body = BytesParser().parsebytes(b"Content-Type: " + self.headers["Content-Type"].encode() + b"\r\n\r\n" + self.rfile.read(size))
        parts = {p.get_param("name", header="content-disposition"): p.get_payload(decode=True) or b"" for p in body.walk() if not p.is_multipart()}
        question = parts.get("question", b"").decode(errors="replace")[:500]
        note(question=question, file=len(parts.get("file", b"")), sender=self.headers.get("X-Real-IP"))
        self.give(200, f"Thank you. We have your question: {question}")


context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH, cafile="/lab/ca.pem")
context.load_cert_chain("/keys/enquiries.pem", "/keys/enquiries-key.pem")
context.verify_mode = ssl.CERT_REQUIRED
class Both(ThreadingHTTPServer):   # IPv6, and IPv4 with it
    address_family = socket.AF_INET6


server = Both(("::", 8443), Desk)
server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
print("enquiries is ready", flush=True)
server.serve_forever()
