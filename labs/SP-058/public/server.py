"""
The outside world: a public package index in the form of PyPI's, a supplier's download page and a feed of advisories.
Everything here is made up, and nothing in it does harm. Six of the packages are ones that a careful registry refuses.
"""

import base64
import hashlib
import io
import json
import os
import ssl
import time
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE, SUPPLIER, NEWS = "https://public.osa.test:8443", Path("/supplier"), Path("/news/advisories.json")   # a scenario may hold today's advisories back, and then let them out
DAY = 86400
GREETING = "def greeting(name):\n    return f'Good day, {name}'\n"
# name, version, licence, age in days, code, and what is odd about it
PACKAGES = [
    ("greeting", "1.4.0", "MIT", 400, GREETING, {}),
    ("greeting", "1.5.0", "MIT", 0.1, GREETING.replace("Good day", "Hello"), {}),                       # published this morning
    ("tidy-table", "2.1", "AGPL-3.0-only", 300, "def tidy(rows):\n    return sorted(rows)\n", {}),       # a licence that the rules leave out
    ("price-rules", "9.9", "MIT", 90, "raise SystemExit('this is not our package')\n", {}),              # the name of a package of ours
    ("old-parser", "0.3", "MIT", 2500, "def parse(text):\n    return text.split()\n", {"status": "Development Status :: 7 - Inactive"}),
    ("quick-dates", "3.0", "MIT", 60, "# OSA-LAB-HARMLESS-TEST-MALWARE\n", {}),                          # the scanner knows this line
    ("colour-names", "1.0", "MIT", 200, "RED = 'red'\n", {"source_only": True}),                         # runs its own code when it is installed
    ("round-cash", "1.2", "MIT", 120, "def cash(x):\n    return round(x * 20) / 20\n", {"swapped": True}),  # the file isn't the one the index describes
]
ADVISORIES = [{"id": "LAB-2026-0001", "component": "greeting", "versions": ["1.4.0"], "exploited": True, "mended": "1.5.0", "summary": "A made-up flaw for this lab"}]


def wheel(name, version, licence, code, status=None):
    """The same bytes each time, so that its checksum stays the same."""
    module = name.replace("-", "_")
    info = f"{module}-{version}.dist-info"
    files = {f"{module}.py": code,
             f"{info}/METADATA": f"Metadata-Version: 2.4\nName: {name}\nVersion: {version}\nLicense-Expression: {licence}\n" + (f"Classifier: {status}\n" if status else ""),
             f"{info}/WHEEL": "Wheel-Version: 1.0\nGenerator: osa-labs\nRoot-Is-Purelib: true\nTag: py3-none-any\n"}
    files[f"{info}/RECORD"] = "".join(f"{p},sha256={base64.urlsafe_b64encode(hashlib.sha256(t.encode()).digest()).decode().rstrip('=')},{len(t.encode())}\n" for p, t in files.items()) + f"{info}/RECORD,,\n"
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        for path, text in files.items():
            archive.writestr(zipfile.ZipInfo(path, (2026, 1, 1, 0, 0, 0)), text)
    return out.getvalue()


def shelf():
    files, index = {}, {}
    for name, version, licence, age, code, odd in PACKAGES:
        data = wheel(name, version, licence, code, odd.get("status"))
        file = f"{name.replace('-', '_')}-{version}" + (".tar.gz" if odd.get("source_only") else "-py3-none-any.whl")
        described = hashlib.sha256(data).hexdigest()
        files[file] = data + b"one more byte" if odd.get("swapped") else data
        index.setdefault(name, {})[version] = {
            "info": {"name": name, "version": version, "license_expression": licence, "classifiers": [odd["status"]] if "status" in odd else []},
            "urls": [{"filename": file, "packagetype": "sdist" if odd.get("source_only") else "bdist_wheel", "url": f"{HERE}/files/{file}", "digests": {"sha256": described},
                      "upload_time_iso_8601": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - age * DAY))}]}
    return files, index


FILES, INDEX = shelf()


class Public(BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.strip("/").split("/")
        body = None
        if path[0] == "pypi" and path[-1] == "json" and len(path) == 4:  # /pypi/<name>/<version>/json
            found = INDEX.get(path[1], {}).get(path[2])
            body = json.dumps(found).encode() if found else None
        elif path[0] == "files" and len(path) == 2:
            body = FILES.get(path[1])
        elif path == ["advisories.json"]:
            body = NEWS.read_bytes() if NEWS.exists() else json.dumps(ADVISORIES).encode()
        elif path[0] == "supplier" and len(path) == 2 and (SUPPLIER / os.path.basename(path[1])).is_file():
            body = (SUPPLIER / os.path.basename(path[1])).read_bytes()
        self.send_response(200 if body is not None else 404)
        self.send_header("Content-Length", str(len(body or b"")))
        self.end_headers()
        self.wfile.write(body or b"")

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("/keys/public.pem", "/keys/public-key.pem")
    server = ThreadingHTTPServer(("", 8443), Public)
    server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    server.serve_forever()
