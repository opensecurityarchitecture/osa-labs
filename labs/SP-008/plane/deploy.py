"""
Puts a release of the shop's website in its place. It checks what SP-058's till checks: the signature, the builder, the repository the code came from, and
an approval by somebody who didn't write the change. Whatever fails, the release that runs keeps running.
"""

import hashlib
import json
import shutil
import ssl
import subprocess
import tarfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import till
from common import Caller, Refused, fresh, person, plain
from till import No

till.RULES |= {"repository": "shop/shopfront"}
RELEASE, LOG = Path("/release"), Path("/evidence/deployer.jsonl")


def put(version, who):
    folder, commit, approver = till.checked(version)
    name = f"{version}-{time.time_ns()}"
    place = RELEASE / "versions" / name
    with tarfile.open(folder / "release.tar.gz") as tar:
        tar.extractall(place, filter="data")
    if not (place / "shopfront.py").is_file():
        raise No("there is no website in it")
    now = {"release": version, "commit": commit, "approved_by": approver, "started_by": who, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "folder": name,
           "shopfront.py": hashlib.sha256((place / "shopfront.py").read_bytes()).hexdigest()}
    (RELEASE / "next.json").write_text(json.dumps(now))
    (RELEASE / "next.json").rename(RELEASE / "now.json")
    for old in sorted((RELEASE / "versions").iterdir(), key=lambda p: p.stat().st_mtime)[:-3]:
        shutil.rmtree(old, ignore_errors=True)
    return now


class Deployer(BaseHTTPRequestHandler):
    def do_POST(self):
        who = person(self.connection.getpeercert())
        version = self.rfile.read(min(int(self.headers.get("Content-Length", 0)), 60)).decode(errors="replace").strip()
        entry = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "who": who, "release": version[:40]}
        try:
            if not version.replace(".", "").isalnum():
                raise No("that isn't a version")
            now = put(version, who)
            entry.update(answer="running", approved_by=now["approved_by"], says=f"commit {now['commit'][:10]}")
        except No as reason:
            entry.update(answer="refused", why=str(reason))
        except (Refused, OSError, KeyError, ValueError, tarfile.TarError, subprocess.TimeoutExpired) as error:
            entry.update(answer="failed", why=f"{type(error).__name__} {plain(error)[:160]}")
        with lock, LOG.open("a") as log:
            log.write(json.dumps(entry) + "\n")
        data = json.dumps(entry).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    lock = threading.Lock()
    till.me = Caller("/run/id/svid.0.pem", "/run/id/svid.0.key")
    next(renew := fresh())
    threading.Thread(target=lambda: [time.sleep(60) or next(renew) for _ in iter(int, 1)], daemon=True).start()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("/keys/deployer.pem", "/keys/deployer-key.pem")
    context.load_verify_locations("/lab/ca.pem")
    context.verify_mode = ssl.CERT_REQUIRED
    server = ThreadingHTTPServer(("", 8443), Deployer)
    server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    print("the deployer is ready", flush=True)
    server.serve_forever()
