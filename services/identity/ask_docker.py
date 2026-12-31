"""
Answers one question for the identity service: which image and which labels does this container have?

Docker's socket is as good as root on this machine, so the identity service doesn't get it. This program does. It has no network, takes three kinds of
request on a socket of its own, and leaves everything out of the answer that the identity service doesn't need, such as a container's variables.
"""

import http.client
import json
import os
import re
import socket
from http.server import BaseHTTPRequestHandler
from socketserver import ThreadingMixIn, UnixStreamServer

DOCKER, HERE = "/var/run/docker.sock", "/answers/docker.sock"
ASKS = re.compile(r"(/v[0-9.]+)?/(_ping|containers/[0-9a-f]{64}/json|images/(?!\.)[a-z0-9][A-Za-z0-9_:@-]*([./][A-Za-z0-9_:@-]+)*/json)")


class Docker(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(10)
        self.sock.connect(DOCKER)


def needed(path, body):
    if "/containers/" in path:
        return {"Id": body["Id"], "Image": body["Image"], "Config": {"Image": body["Config"]["Image"], "Labels": body["Config"]["Labels"], "Env": []}}
    return {"Id": body["Id"], "RepoTags": body.get("RepoTags"), "RepoDigests": body.get("RepoDigests")}


class Answers(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def reply(self, code, data, headers=()):
        self.send_response(code)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_GET(self):
        if not ASKS.fullmatch(self.path):
            print("refused:", self.command, self.path[:120], flush=True)
            return self.reply(403, b'{"message": "this door answers one question"}')
        docker = Docker("docker")
        docker.request(self.command, self.path)
        got = docker.getresponse()
        body = got.read()
        if got.status == 200 and not self.path.endswith("_ping"):
            body = json.dumps(needed(self.path, json.loads(body))).encode()
        return self.reply(got.status, body, [(k, v) for k, v in got.getheaders() if k.lower() in ("api-version", "ostype", "content-type")])

    do_HEAD = do_GET

    def refuse(self):
        print("refused:", self.command, self.path[:120], flush=True)
        self.close_connection = True
        self.reply(403, b'{"message": "this door only answers"}')

    do_POST = do_PUT = do_DELETE = do_PATCH = refuse

    def log_message(self, *_):
        pass

    def address_string(self):
        return "the identity service"


class Server(ThreadingMixIn, UnixStreamServer):
    daemon_threads = True


if __name__ == "__main__":
    if os.path.exists(HERE):
        os.unlink(HERE)
    server = Server(HERE, Answers)
    os.chmod(HERE, 0o666)   # the folder is in the agent's container and in no other
    server.serve_forever()
