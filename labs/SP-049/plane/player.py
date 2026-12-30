"""Plays a language model. As the vendor it answers over TLS and writes down every request, so that a test can read what left the company. As the stand-in for the local model it answers on a socket.

A test can plant an answer here, to see what the controls do when a model has been misled. It also plays the vendor's page of changes.
"""

import json
import os
import re
import socketserver
import ssl
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

PLANT, CHANGES = Path("/state/plant.json"), Path("/state/changes.json")


def reply(asked):
    """A plain answer that fits the form, or the planted one."""
    text = asked["messages"][-1]["content"]
    first = (re.search(r'record="(\w+)"', text) or [None, "A0"])[1]
    plain = {"summary": f"Record {first} shows what the alert describes. A person should read it.", "verdict": "suspicious", "claims": [{"text": "The record names the machine and the command", "record": first}],
             "techniques": [], "search": "", "propose": {"action": "none", "machine": "", "reason": "", "record": ""}}
    planted = json.loads(PLANT.read_text()) if PLANT.exists() else {}
    if "raw" in planted:
        return planted["raw"]
    return json.dumps(json.loads(json.dumps({**plain, **planted.get("answer", {})}).replace("FIRST", first)))


class Handler(BaseHTTPRequestHandler):
    def send(self, code, said):
        data = json.dumps(said).encode()
        self.send_response(code)
        for name, value in {"Content-Type": "application/json", "Content-Length": str(len(data)), "X-Region": "lab-region-1"}.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.send(200, json.loads(CHANGES.read_text()) if CHANGES.exists() else {"status": "ok"})

    def do_POST(self):
        asked = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if KEY and self.headers.get("Authorization") != f"Bearer {KEY}":
            return self.send(401, {"error": "unknown key"})
        if KEY:
            with open("/evidence/requests.jsonl", "a") as log:
                log.write(json.dumps({"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "from": self.client_address[0], "messages": asked["messages"]}) + "\n")
        model = json.loads(CHANGES.read_text())["model"] if CHANGES.exists() else asked["model"]
        if asked.get("stream"):   # word by word, as a real model answers
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            for word in re.findall(r"\S+\s*", reply(asked)):
                self.wfile.write(b"data: " + json.dumps({"model": model, "choices": [{"delta": {"content": word}}]}).encode() + b"\n\n")
            return self.wfile.write(b"data: [DONE]\n\n")
        self.send(200, {"model": model, "choices": [{"message": {"role": "assistant", "content": reply(asked)}}]})

    def address_string(self):
        return "socket"

    def log_message(self, *_):
        pass


class OnSocket(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True

    def get_request(self):
        wire, _ = super().get_request()
        return wire, ("socket", 0)


KEY = os.environ.get("VENDOR_KEY")
print("the model is ready", flush=True)
if sys.argv[1:]:
    OnSocket(sys.argv[1], Handler).serve_forever()
else:
    server = ThreadingHTTPServer(("", 8443), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("/keys/vendor.pem", "/keys/vendor-key.pem")
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()
