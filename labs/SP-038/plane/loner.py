"""A system without an agent: the server that somebody started and told nobody about, or the old label press. It speaks plain HTTP and says what it runs."""

import json
import os
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

NAME, PROGRAM, VERSION, PASSWORD = (os.environ[k] for k in ("NAME", "PROGRAM", "VERSION", "PASSWORD"))


class Answer(BaseHTTPRequestHandler):
    def say(self, code, what):
        data = json.dumps(what).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.say(200, {"program": PROGRAM, "version": VERSION})

    def do_POST(self):
        said = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        good = PASSWORD != "" and said.get("password") == PASSWORD
        self.say(200 if good else 401, {"welcome": "admin"} if good else {"why": "wrong password"})

    def log_message(self, *_):
        pass


def open_port(port):   # an administration port and a file share, as such systems have, so that a refusal means something
    server = socket.create_server(("", port))
    while True:
        server.accept()[0].close()


for port in (22, 445):
    threading.Thread(target=open_port, args=(port,), daemon=True).start()
print(NAME, "is ready", flush=True)
ThreadingHTTPServer(("", 8443), Answer).serve_forever()
