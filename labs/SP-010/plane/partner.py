"""
The partner's own sign-in service: a firm of accountants, outside. It knows its people by their certificates, and vouches for them to us.
What it says about somebody stands in claims.json, so that a test can make it say too much.
"""

import base64
import hashlib
import json
import secrets
import time
import urllib.parse
from pathlib import Path

from common import No, serve
from keycloak import plainly, signed

ME, codes = "https://partner.osa.test:8443", {}


def answer(call):
    if call.path == "/authorize":
        if not call.person:
            raise No(401, "the accountants don't know you")
        q, code = call.query, secrets.token_urlsafe(32)
        if (q["client_id"], q["redirect_uri"]) != ("osa-labs", "https://login.osa.test:8443/realms/lab/broker/partner/endpoint"):
            raise No(400, "the accountants vouch for their people to OSA labs, and to nobody else")
        codes[code] = {**q, "who": call.person, "until": time.time() + 60}
        return 302, None, {"Location": q["redirect_uri"] + "?" + urllib.parse.urlencode({"code": code, "state": q["state"]})}
    if call.path == "/token" and call.method == "POST":
        ours = codes.pop(call.body["code"], None)
        if not ours or ours["until"] < time.time() or ours["code_challenge"] != plainly(hashlib.sha256(call.body["code_verifier"].encode()).digest()):
            raise No(400, "that code was used before, or was given to somebody else")
        says, now = json.loads(Path("/state/claims.json").read_text()), int(time.time())
        said = {"iss": ME, "aud": "osa-labs", "sub": ours["who"], "nonce": ours.get("nonce"), "iat": now, "exp": now + 120, "jti": secrets.token_hex(16), "preferred_username": ours["who"],
                "email": f"{ours['who']}@accountants.example", "email_verified": True, "given_name": ours["who"].title(), "family_name": "Accountant", **says.get(ours["who"], {})}
        token = signed(said, f"/keys/{says.get('key', 'key')}.pem", {"kid": "1"})
        return {"access_token": base64.urlsafe_b64encode(secrets.token_bytes(24)).decode(), "token_type": "Bearer", "expires_in": 60, "id_token": token}
    raise No(404, "there is nothing here")


if __name__ == "__main__":
    print("the partner is ready", flush=True)
    serve(answer, pair=("/keys/server.pem", "/keys/server-key.pem"), callers="/lab/ca.pem", known=None, forms=True)
