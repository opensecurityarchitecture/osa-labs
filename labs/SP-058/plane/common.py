"""What the programs of this lab share: an identity that is renewed each minute, calls over mutual TLS, and Gitea's files and packages."""

import json
import os
import re
import ssl
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

CODE, KEYS = "https://code.osa.test:8443/", "https://keys.osa.test:8200/v1/"
API = CODE + "api/v1/"


class Refused(Exception):
    def __init__(self, code, text):
        super().__init__(f"{code} {text}")
        self.code, self.text = code, text


def fresh():
    """Renews the identity each time it is asked. It lasts five minutes."""
    while True:
        got = subprocess.run(["spire-agent", "api", "fetch", "x509", "-socketPath", "/run/spire/agent.sock", "-write", "/run/id/", "-silent"], capture_output=True, text=True)
        if got.returncode:
            print("identity:", (got.stdout + got.stderr).strip()[-120:], flush=True)
            if not os.path.exists("/run/id/svid.0.pem"):
                time.sleep(2)
                continue
        yield


def title(program, version):
    """The name of the issue where people approve a release."""
    return f"Release {version}" if program == "price-list" else f"Release {program} {version}"


def person(certificate):
    """The name in the certificate that a caller showed."""
    names = [value for part in certificate.get("subject", ()) for key, value in part if key == "commonName"]
    return names[0].removesuffix(".osa.test") if names else "nobody"


class Caller:
    """One identity: a certificate and its key, read again for each call because a program's changes every few minutes."""

    def __init__(self, cert, key):
        self.cert, self.key = cert, key

    def send(self, url, method="GET", data=None, headers=None):
        context = ssl.create_default_context(cafile="/lab/ca.pem")
        context.load_cert_chain(self.cert, self.key)
        request = urllib.request.Request(url, method=method, data=data, headers=headers or {})
        try:
            with urllib.request.urlopen(request, context=context, timeout=20) as answer:
                return answer.read()
        except urllib.error.HTTPError as error:
            raise Refused(error.code, error.read().decode(errors="replace")[:400]) from None

    def ask(self, url, method="GET", body=None):
        got = self.send(url, method, json.dumps(body).encode() if body is not None else None, {"Content-Type": "application/json"})
        return json.loads(got or b"{}")

    def text(self, repo, path, ref="main"):
        return self.send(f"{API}repos/{repo}/raw/{urllib.parse.quote(path)}?ref={ref}").decode()

    def put(self, url, data):
        return self.send(url, "PUT", data, {"Content-Type": "application/octet-stream"})

    def upload(self, url, filename, data, fields):
        """A form with one file, as `twine` sends a package."""
        edge = uuid.uuid4().hex
        form = b"".join(f'--{edge}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode() for k, v in fields.items())
        form += f'--{edge}\r\nContent-Disposition: form-data; name="content"; filename="{filename}"\r\nContent-Type: application/octet-stream\r\n\r\n'.encode() + data + f"\r\n--{edge}--\r\n".encode()
        return self.send(url, "POST", form, {"Content-Type": f"multipart/form-data; boundary={edge}"})

    def packages(self, owner, kind="generic"):
        """Every package of one owner: (name, version), newest first."""
        out, page = [], 1
        while more := self.ask(f"{API}packages/{owner}?type={kind}&limit=50&page={page}"):
            out += [(p["name"], p["version"]) for p in more]
            page += 1
        return out


def plain(text):
    return re.sub(r"\s+", " ", str(text)).strip()
