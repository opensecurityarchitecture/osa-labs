"""Calls to the sign-in service, for the setup and for the programs that manage it. Each signs in with its own key, so there is no password to keep."""

import base64
import json
import os
import ssl
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

LOGIN, REALM = "https://login.lab.test:8443", "lab"
BASE = os.environ.get("SIGN_IN", LOGIN)   # where this program reaches it. Its name for itself stays the same
TRUST = os.environ.get("TRUST", "/lab/ca.pem")


class Refused(Exception):
    def __init__(self, code, text):
        super().__init__(f"{code} {text}")
        self.code, self.text = code, text


def plainly(data):
    data = data if isinstance(data, bytes) else json.dumps(data, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def unpacked(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def send(url, method="GET", data=None, headers=None, timeout=30):
    """The answer's body and its headers. A refusal is an exception with the code and the text."""
    request = urllib.request.Request(url, method=method, data=data, headers=headers or {})
    try:
        with urllib.request.urlopen(request, context=ssl.create_default_context(cafile=TRUST), timeout=timeout) as answer:
            return answer.read(), answer.headers
    except urllib.error.HTTPError as error:
        raise Refused(error.code, error.read().decode(errors="replace")[:600]) from None


def signed(claims, key, header=None):
    """A statement signed with a P-384 key, as ES384 has it: the two numbers one after the other."""
    text = plainly({"alg": "ES384", "typ": "JWT", **(header or {})}) + "." + plainly(claims)
    der = subprocess.run(["openssl", "dgst", "-sha384", "-sign", key], input=text.encode(), capture_output=True, check=True).stdout
    at, out = 3 if der[1] & 0x80 else 2, b""
    for _ in range(2):
        size = der[at + 1]
        out += der[at + 2:at + 2 + size].lstrip(b"\0").rjust(48, b"\0")
        at += 2 + size
    return text + "." + plainly(out)


def public(pem):
    """A P-384 public key in the form that a sign-in service reads."""
    raw = base64.b64decode("".join(x for x in pem.splitlines() if "-" not in x[:1]))[-96:]
    return {"kty": "EC", "crv": "P-384", "use": "sig", "alg": "ES384", "kid": "1", "x": plainly(raw[:48]), "y": plainly(raw[48:])}


class Client:
    """A program's own account. It asks for a new token shortly before the old one ends."""

    def __init__(self, name, key=None, secret=None, realm=REALM):
        self.name, self.key, self.secret, self.realm, self.token, self.until = name, key, secret, realm, None, 0

    def bearer(self):
        if time.time() < self.until - 10:
            return self.token
        form = {"grant_type": "client_credentials", "client_id": self.name}
        if self.key:
            now = int(time.time())
            form |= {"client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "client_assertion": signed(
                {"iss": self.name, "sub": self.name, "aud": f"{LOGIN}/realms/{self.realm}", "jti": str(uuid.uuid4()), "iat": now, "exp": now + 30}, self.key, {"kid": "1"})}
        else:
            form["client_secret"] = self.secret
        got = json.loads(send(f"{BASE}/realms/{self.realm}/protocol/openid-connect/token", "POST", urllib.parse.urlencode(form).encode())[0])
        self.token, self.until = got["access_token"], time.time() + got["expires_in"]
        return self.token

    def ask(self, url, method="GET", body=None, fine=(), kind="application/json", again=True):
        """One call. `fine` names the refusals that mean it was done before."""
        try:
            data, headers = send(url, method, json.dumps(body).encode() if body is not None else None, {"Authorization": "Bearer " + self.bearer(), "Content-Type": kind})
        except Refused as error:
            if error.code == 401 and again:   # the token counts no longer: new signing keys, or a directory that came back from its copy
                self.until = 0
                return self.ask(url, method, body, fine, kind, again=False)
            if error.code in fine:
                return None
            raise
        return json.loads(data) if data else {"made": (headers.get("Location") or "").rsplit("/", 1)[-1]}

    def admin(self, path, method="GET", body=None, fine=(), realm=REALM):
        return self.ask(f"{BASE}/admin/realms/{realm}{path}", method, body, fine)

    def may_administer(self, client, realm=REALM):
        """The administration takes only tokens that were made for it. This scope names it in the tokens of one program, and the program's roles say what it may do there."""
        scope = next(s["id"] for s in self.admin("/client-scopes", realm=realm) if s["name"] == "kc-admin-api")
        self.admin(f"/clients/{client}/default-client-scopes/{scope}", "PUT", realm=realm)


def env(name):
    return os.environ.get(name)
