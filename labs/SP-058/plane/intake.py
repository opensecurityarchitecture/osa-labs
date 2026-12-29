"""
The single way in for software from outside. It fetches a package from the public index or an update from a supplier, holds it against the
rules, and puts what passes into our own registry with a note of where it came from. Every answer is written down.
"""

import base64
import hashlib
import io
import json
import re
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from common import CODE, Caller, Refused, fresh, person

PUBLIC, LOG = "https://public.osa.test:8443", Path("/evidence/intake.jsonl")
KNOWN_BAD = [b"OSA-LAB-HARMLESS-TEST-MALWARE"]
NAME, VERSION = re.compile(r"[a-z0-9][a-z0-9-]{0,60}"), re.compile(r"[0-9][0-9a-z.]{0,30}")
OUTSIDE = ssl.create_default_context(cafile="/lab/ca.pem")


class No(Exception):
    """The answer is no, with the reason."""


def get(url):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "osa-labs intake"}), context=OUTSIDE, timeout=10) as answer:
            return answer.read(50_000_000)
    except urllib.error.HTTPError as error:
        raise No(f"the public index answers {error.code}") from None


def rules():
    return json.loads(me.text("security/rules", "rules.json")), json.loads(me.text("security/rules", "denied.json"))


def package(name, version, who):
    if not NAME.fullmatch(name) or not VERSION.fullmatch(version):
        raise No("that isn't a package's name and version")
    law, denied = rules()
    if name in law["our_names"]:
        raise No(f"{name} is the name of a package of ours, so it never comes from outside")
    source = law["registries"][0]
    about = json.loads(get(f"{source}/pypi/{name}/{version}/json"))
    wheels = [u for u in about["urls"] if u["packagetype"] == "bdist_wheel"]
    if not wheels:
        raise No("it comes as source only, and would run its own code when it is installed")
    file = wheels[0]
    age = (time.time() - time.mktime(time.strptime(file["upload_time_iso_8601"], "%Y-%m-%dT%H:%M:%SZ")) + time.timezone) / 86400
    early = law["early"].get(f"{name} {version}")
    if age < law["minimum_age_days"] and not early:
        raise No(f"it was published {age:.1f} days ago, and the rules ask for {law['minimum_age_days']}")
    licence = about["info"]["license_expression"]
    if licence not in law["licences"]:
        raise No(f"its licence is {licence}, which the rules leave out")
    if set(about["info"]["classifiers"]) & set(law["unsupported"]):
        raise No("its authors no longer support it")
    if not file["url"].startswith(source + "/"):
        raise No("the index points to another address for the file")
    data = get(file["url"])
    digest = hashlib.sha256(data).hexdigest()
    if digest != file["digests"]["sha256"]:
        raise No("the file isn't the one that the index describes: its checksum differs")
    if digest in denied:
        raise No(f"security operations blocked it: {denied[digest]}")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        if any(bad in archive.read(f) for f in archive.namelist() for bad in KNOWN_BAD):
            raise No("the scanner found known malware in it")
    me.upload(f"{CODE}api/packages/approved/pypi", file["filename"], data, {"name": name, "version": version, "sha256_digest": digest, "filetype": "bdist_wheel", "pyversion": "py3", "metadata_version": "2.4", ":action": "file_upload", "protocol_version": "1"})
    return {"sha256": digest, "from": file["url"], "licence": licence, "age_days": round(age, 1), "file": file["filename"]}


def update(product, version, who):
    """A supplier's update: the archive, its signature, its parts list and what the supplier says about known flaws."""
    if not NAME.fullmatch(product) or not VERSION.fullmatch(version):
        raise No("that isn't a product's name and version")
    law, denied = rules()
    if product not in law["suppliers"]:
        raise No("the rules name no supplier for it")
    base = f"{PUBLIC}/supplier/{product}-{version}"
    parts = {kind: get(f"{base}.{kind}") for kind in ("tar.gz", "sig.json", "sbom.json", "vex.json")}
    with tempfile.TemporaryDirectory() as folder:
        for kind, data in parts.items():
            (Path(folder) / kind).write_bytes(data)
        checked = subprocess.run(["cosign", "verify-blob", "--key", law["suppliers"][product], "--insecure-ignore-tlog", "--bundle", f"{folder}/sig.json", f"{folder}/tar.gz"], capture_output=True, text=True, timeout=30)
    if checked.returncode:
        raise No("the supplier's signature doesn't match the file")
    digest = hashlib.sha256(parts["tar.gz"]).hexdigest()
    if digest in denied:
        raise No(f"security operations blocked it: {denied[digest]}")
    if json.loads(parts["sbom.json"]).get("bomFormat") != "CycloneDX":
        raise No("it has no parts list")
    for kind, data in parts.items():
        me.put(f"{CODE}api/packages/approved/generic/{product}/{version}/{product}-{version}.{kind}", data)
    return {"sha256": digest, "from": base, "parts": len(json.loads(parts["sbom.json"])["components"])}


def advisories():
    """Keeps today's advisories beside the approved packages, where a build can read them. A build has no way outside."""
    place, last = f"{CODE}api/packages/approved/generic/advisories/today", None
    while True:
        try:
            today = get(f"{PUBLIC}/advisories.json")
            if today != last:
                try:
                    me.send(place, "DELETE")
                except Refused:
                    pass   # there were none yet
                me.put(f"{place}/advisories.json", today)
                last = today
        except (Refused, OSError) as error:
            print("advisories:", type(error).__name__, flush=True)
        time.sleep(10)


class Intake(BaseHTTPRequestHandler):
    def do_GET(self):
        """The advisories that came in from outside today, for whoever holds them against the releases."""
        data = get(f"{PUBLIC}/advisories.json") if self.path == "/advisories" else b"[]"
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        who = person(self.connection.getpeercert())
        entry, code = {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "who": who}, 200
        try:
            asked = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length", 0)), 2000)))
            kind, name, version = asked["kind"], asked["name"], asked["version"]
            entry.update(kind=kind, name=name, version=version)
            entry.update({"package": package, "update": update}[kind](name, version, who), answer="approved")
        except No as reason:
            entry.update(answer="refused", why=str(reason))
        except Refused as error:
            already = error.code == 409
            entry.update(answer="approved" if already else "failed", why="it is in the registry already" if already else str(error)[:200])
        except (KeyError, ValueError, OSError, zipfile.BadZipFile) as error:
            entry.update(answer="failed", why=type(error).__name__)
        with lock, LOG.open("a") as log:
            log.write(json.dumps(entry) + "\n")
        data = json.dumps(entry).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    lock = threading.Lock()
    me = Caller("/run/id/svid.0.pem", "/run/id/svid.0.key")
    next(renew := fresh())
    threading.Thread(target=lambda: [time.sleep(60) or next(renew) for _ in iter(int, 1)], daemon=True).start()
    threading.Thread(target=advisories, daemon=True).start()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("/keys/intake.pem", "/keys/intake-key.pem")
    context.load_verify_locations("/lab/ca.pem")
    context.verify_mode = ssl.CERT_REQUIRED
    server = ThreadingHTTPServer(("", 8443), Intake)
    server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    print("the intake is ready", flush=True)
    server.serve_forever()
