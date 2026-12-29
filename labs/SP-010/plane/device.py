"""
A person's own device: a browser without a screen, and the passkeys on it. It keeps to the rule that makes a passkey safe against a copied page:
a passkey belongs to one site, and the device offers it nowhere else.
"""

import base64
import hashlib
import html
import json
import os
import re
import ssl
import struct
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from http.cookiejar import LoadError, LWPCookieJar
from pathlib import Path

KEYS = Path(os.environ.get("DEVICE", "/device"))


class Stopped(Exception):
    """The page said no, or there is nothing on this device that fits it."""


def plainly(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def unpacked(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def cbor(value):
    """The few kinds of value that a passkey needs, in the form that WebAuthn asks for."""
    def head(kind, size):
        return bytes([kind << 5 | size]) if size < 24 else bytes([kind << 5 | 24, size]) if size < 256 else bytes([kind << 5 | 25]) + struct.pack(">H", size)
    if isinstance(value, int):
        return head(0, value) if value >= 0 else head(1, -1 - value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        return head(3, len(value.encode())) + value.encode()
    return head(5, len(value)) + b"".join(cbor(k) + cbor(v) for k, v in value.items())


def openssl(*args, stdin=None):
    return subprocess.run(["openssl", *args], input=stdin, capture_output=True, check=True).stdout


class Keys:
    """The passkeys on this device. Each has a key of its own that never leaves the folder."""

    def __init__(self, folder=KEYS):
        self.folder = Path(folder)

    def here(self, site):
        """What can be used now. WITH=device leaves the spare key at home, and WITH=spare is for somebody who lost the device."""
        kept = [json.loads(f.read_text()) for f in sorted(self.folder.glob("*.json"), key=lambda f: f.stat().st_mtime)]
        have = os.environ.get("WITH", "")
        return [k for k in kept if k["site"] == site and (not have or k["spare"] == (have == "spare"))]

    def clear(self):
        for file in self.folder.glob("*.json"):
            file.unlink()

    def make(self, site, user, spare, alone):
        ident = os.urandom(32)
        pem = openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout")   # P-256, which is what the passkeys and security keys in the shops sign with
        point = openssl("ec", "-pubout", "-outform", "DER", stdin=pem)[-64:]
        path = self.folder / f"{plainly(ident)[:16]}.json"
        with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as file:
            json.dump({"id": plainly(ident), "site": site, "user": user, "spare": spare, "alone": alone, "key": pem.decode()}, file)
        cose = cbor({1: 2, 3: -7, -1: 1, -2: point[:32], -3: point[32:]})
        return ident, hashlib.sha256(site.encode()).digest() + b"\x45" + struct.pack(">I", 0) + bytes(16) + struct.pack(">H", len(ident)) + ident + cose

    def sign(self, key, client):
        said = hashlib.sha256(key["site"].encode()).digest() + b"\x05" + struct.pack(">I", 0)   # present, and checked by a PIN or a finger
        path = Path("/tmp/passkey.pem")
        path.write_text(key["key"])
        try:
            return said, openssl("dgst", "-sha256", "-sign", str(path), stdin=said + hashlib.sha256(client).digest())
        finally:
            path.unlink()


class Stop(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


class Browser:
    """`until` is an address where it stops and reads what was sent there, as a program on the same machine would."""

    def __init__(self, trust="/lab/trust.pem", keys=None, mine=None, until=None, managed=None, shown=()):
        self.keys, self.seen, self.until, self.asks = keys or Keys(), [], until, 0
        self.cookies = LWPCookieJar(str(self.keys.folder / "cookies"))
        try:
            self.cookies.load(ignore_discard=True)
        except (OSError, LoadError):
            pass
        self.opener = self.firm = self.wire(trust)
        if mine:   # a certificate from somebody's own firm is shown to that firm's sign-in service, and to nobody else
            self.firm = self.wire(trust, mine)
        self.known = self.wire(trust, managed) if managed else self.opener   # and the certificate of a managed device to ours, and to the names in `shown`
        self.shown = {"login.osa.test", *shown}

    def wire(self, trust, mine=None):
        context = ssl.create_default_context(cafile=trust)
        if mine:
            context.load_cert_chain(*mine)
        return urllib.request.build_opener(urllib.request.HTTPSHandler(context=context), urllib.request.HTTPCookieProcessor(self.cookies), Stop())

    def close(self):
        self.cookies.save(ignore_discard=True)

    def load(self, url, form=None):
        """One page, after any redirects."""
        for _ in range(12):
            self.seen.append(url)
            if self.until and url.startswith(self.until):
                return 0, url, ""
            request = urllib.request.Request(url, data=urllib.parse.urlencode(form).encode() if form is not None else None, headers={"Accept": "text/html, */*;q=0.5"})
            host = urllib.parse.urlsplit(url).hostname
            through = self.firm if host == "partner.osa.test" else self.known if host in self.shown else self.opener
            try:
                with through.open(request, timeout=30) as answer:
                    return answer.status, url, answer.read().decode(errors="replace")
            except urllib.error.HTTPError as error:
                if error.code in (301, 302, 303, 307, 308):
                    url, form = urllib.parse.urljoin(url, error.headers["Location"]), None
                    continue
                return error.code, url, error.read().decode(errors="replace")
        raise Stopped("the pages send this browser round in a circle")

    def visit(self, url, name=None, code=None, spare=False):
        """Opens a page, and answers what a sign-in page asks with what is on this device."""
        status, at, page = self.load(url)
        for _ in range(8):
            if "registerByWebAuthn(" in page:
                alone = "webauthn-register-passwordless" in action(page, at)   # a key that opens the door by itself, or one that is asked for as the second
                form = self.enrol(at, page, spare or not alone, alone)
            elif 'name="password"' in page and code:   # this page offers a passkey as well, and whoever is new has none yet
                form, code = {"username": name, "password": code}, None
            elif "authenticateByWebAuthn(" in page:
                form = self.prove(at, page)
                self.asks += 1
            else:
                return status, at, page
            status, at, page = self.load(action(page, at), form)
        raise Stopped("the sign-in page keeps asking")

    def asked(self, at, page, what):
        """What the page hands to the browser. The site it names has to be the site the page came from."""
        block = page[page.index(what):]
        block = block[:block.index("};")] if "};" in block else block
        block = page[max(0, page.index(what) - 3000):page.index(what)] + block
        got = {k: html.unescape(json.loads(v)) if v[0] == '"' else v for k, v in re.findall(r'(\w+)\s*:\s*("(?:[^"\\]|\\.)*"|true|false|[0-9]+)', block)}
        host = urllib.parse.urlsplit(at).hostname
        site = got.get("rpId") or host
        if host != site and not host.endswith("." + site):
            raise Stopped(f"{host} asks for a passkey of {site}. A browser refuses that")
        return got, site

    def client(self, at, kind, challenge):
        where = urllib.parse.urlsplit(at)
        return json.dumps({"type": kind, "challenge": challenge.rstrip("="), "origin": f"{where.scheme}://{where.netloc}", "crossOrigin": False}, separators=(",", ":")).encode()

    def enrol(self, at, page, spare, alone):
        got, site = self.asked(at, page, "registerByWebAuthn(")
        client = self.client(at, "webauthn.create", got["challenge"])
        ident, said = self.keys.make(site, got["userid"], spare, alone)
        return {"clientDataJSON": plainly(client), "attestationObject": plainly(cbor({"fmt": "none", "attStmt": {}, "authData": said})), "publicKeyCredentialId": plainly(ident),
                "authenticatorLabel": "spare key" if spare else "this device", "transports": "usb" if spare else "internal", "authenticatorAttachment": "cross-platform" if spare else "platform", "error": ""}

    def prove(self, at, page):
        got, site = self.asked(at, page, "authenticateByWebAuthn(")
        wanted = re.findall(r'name="authn_use_chk" value="([^"]+)"', page)
        fits = [k for k in self.keys.here(site) if (k["id"] in wanted if wanted else k["alone"])]
        fits.sort(key=lambda k: not k["spare"])   # the device's own passkey comes before the spare key
        if not fits:
            raise Stopped(f"there is no passkey for {site} on this device")
        key, client = fits[-1], self.client(at, "webauthn.get", got["challenge"])
        said, signature = self.keys.sign(key, client)
        return {"clientDataJSON": plainly(client), "authenticatorData": plainly(said), "signature": plainly(signature), "credentialId": key["id"], "userHandle": key["user"], "error": ""}


def action(page, at):
    """Where the form of a sign-in page goes."""
    for tag in re.findall(r"<form[^>]*>", page):
        if re.search(r'id="(register|webauth|kc-form-login)"', tag):
            return urllib.parse.urljoin(at, html.unescape(re.search(r'action="([^"]+)"', tag)[1]))
    raise Stopped("this page has no form to answer")


def words(page):
    """The text of a page, for a person to read."""
    page = re.sub(r"(?s)<(script|style|head)\b.*?</\1>", " ", page)
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", page))).strip()
