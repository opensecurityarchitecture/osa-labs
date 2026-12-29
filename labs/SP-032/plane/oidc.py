"""
How an application signs people in here. The request goes ahead to the sign-in service on a line of its own (PAR), so the browser carries a reference and nothing
to change. The code that comes back is good for this browser and this application alone (state, PKCE, nonce). The tokens stay here on the server, and each is
bound to a key of this program (DPoP), so a copy is worth nothing without the key.
"""

import hashlib
import json
import os
import secrets
import subprocess
import threading
import time
import urllib.parse
from pathlib import Path

from common import No, note
from keycloak import LOGIN, REALM, Refused, plainly, public, send, signed
from tokens import genuine

ISSUER = f"{LOGIN}/realms/{REALM}"
OIDC, KEY, PROOF = f"{ISSUER}/protocol/openid-connect", "/keys/key.pem", "/tmp/proof.pem"
HOUR = 3600


def now():
    return int(time.time())


def proof_key():
    """The key that this program's tokens are bound to. It's made at the start, and lives in memory."""
    if not Path(PROOF).exists():
        subprocess.run(["openssl", "ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", PROOF], check=True, capture_output=True)
    said = public(subprocess.run(["openssl", "ec", "-in", PROOF, "-pubout"], check=True, capture_output=True, text=True).stdout)
    return {k: said[k] for k in ("crv", "kty", "x", "y")}


def thumbprint(key):
    """The short form of a key that a token carries (RFC 7638)."""
    return plainly(hashlib.sha256(json.dumps({k: key[k] for k in ("crv", "kty", "x", "y")}, separators=(",", ":"), sort_keys=True).encode()).digest())


def proof(method, url, token=None):
    """Says that whoever makes this call has the key: for this address, now, and once."""
    said = {"jti": secrets.token_hex(16), "htm": method, "htu": url, "iat": now()}
    if token:
        said["ath"] = plainly(hashlib.sha256(token.encode()).digest())
    return signed(said, PROOF, {"typ": "dpop+jwt", "jwk": proof_key()})


class SignIn:
    def __init__(self, app, home, scopes=(), log=None):
        self.app, self.home, self.back, self.log = app, home, f"{home}/signed-in", log
        self.scopes, self.lock, self.waiting, self.sessions, self.used = " ".join(["openid", *scopes]), threading.RLock(), {}, {}, {}

    def itself(self):
        """The application proves who it is with a key. There is no secret to leak."""
        return {"client_id": self.app, "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": signed({"iss": self.app, "sub": self.app, "aud": ISSUER, "jti": secrets.token_hex(16), "iat": now(), "exp": now() + 30}, KEY, {"kid": "1"})}

    def post(self, path, **form):
        """Eight seconds at the most: a browser waits longer than that, so a person gets an answer when the sign-in service is silent."""
        url = f"{OIDC}/{path}"
        return json.loads(send(url, "POST", urllib.parse.urlencode(self.itself() | form).encode(), {"DPoP": proof("POST", url)}, timeout=8)[0] or b"{}")

    def question(self, state, nonce, verifier, **changed):
        """What is asked for, sent ahead. The answer is a reference that is good for a minute."""
        return self.post("ext/par/request", **{"response_type": "code", "scope": self.scopes, "redirect_uri": self.back, "state": state, "nonce": nonce, "code_challenge_method": "S256",
                                               "code_challenge": plainly(hashlib.sha256(verifier.encode()).digest()), **changed})["request_uri"]

    def redeem(self, code, verifier):
        return self.post("token", grant_type="authorization_code", code=code, redirect_uri=self.back, code_verifier=verifier)

    def begin(self, call, **changed):
        """`changed` asks for something more: `prompt="login"` wants the passkey again, however long ago the last sign-in was."""
        state, nonce, verifier, mark = (secrets.token_urlsafe(32) for _ in range(4))
        with self.lock:
            for old in [s for s, w in self.waiting.items() if w["until"] < time.time()]:
                del self.waiting[old]
            self.waiting[state] = {"nonce": nonce, "verifier": verifier, "mark": mark, "to": call.path if call.method == "GET" else "/", "until": time.time() + 300, "changed": changed}
        try:
            reference = self.question(state, nonce, verifier, **changed)
        except Refused as error:
            raise No(503, "the sign-in service doesn't take this application's request: " + error.text[:160]) from None
        return 302, None, {"Location": f"{OIDC}/auth?" + urllib.parse.urlencode({"client_id": self.app, "request_uri": reference}),
                           "Set-Cookie": f"__Host-asked={mark}; Path=/; Secure; HttpOnly; SameSite=Lax"}

    def finish(self, call):
        with self.lock:
            ours = self.waiting.pop(call.query.get("state"), None)   # each question has one answer
        if not ours or ours["until"] < time.time() or ours["mark"] != call.cookies.get("__Host-asked"):
            raise No(403, "this answer was used before, or belongs to another browser")
        if call.query.get("iss", ISSUER) != ISSUER:
            raise No(403, "another sign-in service answered")
        if "code" not in call.query:
            raise No(403, "the sign-in service said no: " + call.query.get("error_description", call.query.get("error", "no reason")))
        try:
            got = self.redeem(call.query["code"], ours["verifier"])
        except Refused as error:
            raise No(403, "the sign-in service refused the code: " + error.text[:160]) from None
        said = genuine(got["id_token"], self.app, ours["nonce"])
        session = secrets.token_urlsafe(32)
        self.sessions[session] = {"who": said["preferred_username"], "roles": said.get("roles", []), "sid": said.get("sid"), "how": said.get("amr", []), "since": said.get("auth_time", said["iat"]), "until": time.time() + HOUR, "changed": ours.get("changed"), **self.held(got)}
        note(self.log, app=self.app, who=said["preferred_username"], event="signed in", source=call.address)
        return 302, None, {"Location": self.home + ours["to"], "Set-Cookie": f"__Host-session={session}; Path=/; Secure; HttpOnly; SameSite=Strict"}

    @staticmethod
    def held(got):
        return {"token": got["access_token"], "fresh until": time.time() + got["expires_in"] - 20, "refresh": got.get("refresh_token")}

    def session(self, call):
        """Whoever this browser belongs to, or nobody. A session ends here when the sign-in service ends it."""
        ours = self.sessions.get(call.cookies.get("__Host-session"))
        return ours if ours and ours["until"] > time.time() else None

    def token(self, session):
        """An access token that is still good. When the sign-in service won't renew it, the session is over."""
        with self.lock:
            if time.time() > session["fresh until"]:
                try:
                    session |= self.held(self.post("token", grant_type="refresh_token", refresh_token=session["refresh"]))
                except Refused:
                    session["until"] = 0
                    raise No(401, "the sign-in service has ended this session. Open the application again") from None
        return session["token"]

    def sign_out(self, call):
        """The sign-in service says that a session is over (OpenID Connect back-channel logout)."""
        said = genuine(call.body["logout_token"], self.app)
        if "http://schemas.openid.net/event/backchannel-logout" not in said.get("events", {}) or "nonce" in said or said["jti"] in self.used:
            raise No(400, "that isn't a sign-out, or it was used before")
        self.used[said["jti"]] = time.time()
        ended = [s for s, d in list(self.sessions.items()) if d["sid"] == said.get("sid")]
        for session in ended:
            note(self.log, app=self.app, who=self.sessions.pop(session)["who"], event="session ended by the sign-in service")
        return {"ended": len(ended)}


def env(name):
    return os.environ[name]
