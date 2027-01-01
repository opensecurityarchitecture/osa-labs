"""
The records API. It checks every call by itself: the token is from our sign-in service, for this API, and names the scope that the call needs. And whoever
calls proves that the token is theirs, with the key it is bound to.
"""

import hashlib
import json
import threading
import time

from common import No, keep_fresh, note, serve
from keycloak import plainly, unpacked
from oidc import thumbprint
from tokens import fits, genuine

ME, LOG = "https://records-api.osa.test:8443", "/evidence/records-api.jsonl"
NEEDS = {"/records": "records.read", "/salaries": "salaries.read"}   # a path that isn't here is refused
used, lock = {}, threading.Lock()


def proved(call, token, said):
    """The proof has to be signed with the token's own key, for this call, now, and for the first time (RFC 9449)."""
    try:
        head, claims, signature = call.headers["DPoP"].split(".")
        kind, proof, raw = json.loads(unpacked(head)), json.loads(unpacked(claims)), unpacked(signature)
        key = kind["jwk"]
        good = kind["typ"] == "dpop+jwt" and kind["alg"] == "ES384" and key["crv"] == "P-384" and "d" not in key and len(raw) == 96 and fits(f"{head}.{claims}", raw, key["x"], key["y"])
    except (AttributeError, KeyError, TypeError, ValueError):
        raise No(401, "this call has no proof that the token is yours") from None
    if not good:
        raise No(401, "the proof isn't signed with the key it names")
    if thumbprint(key) != said.get("cnf", {}).get("jkt"):
        raise No(401, "the token is bound to another key")
    if (proof.get("htm"), proof.get("htu")) != (call.method, ME + call.path) or proof.get("ath") != plainly(hashlib.sha256(token.encode()).digest()):
        raise No(401, "the proof was made for another call")
    if abs(time.time() - proof["iat"]) > 30:
        raise No(401, "the proof is too old")
    with lock:
        for old in [j for j, at in used.items() if at < time.time() - 120]:
            del used[old]
        if proof["jti"] in used:
            raise No(401, "the proof was used before")
        used[proof["jti"]] = time.time()


def answer(call):
    scheme, _, token = (call.headers.get("Authorization") or "").partition(" ")
    who = None
    try:
        if not token:
            raise No(401, "this API takes a token from our sign-in service")
        said = genuine(token, "records-api")
        who = said.get("preferred_username")
        if scheme != "DPoP" or "cnf" not in said:
            raise No(401, "this API takes a token together with the proof that it's yours")
        proved(call, token, said)
        need = NEEDS.get(call.path)
        if call.method != "GET" or not need:
            raise No(404, "this API has no such call")
        if need not in said.get("scope", "").split():
            raise No(403, f"{said.get('azp')} may not ask for {need}")
    except No as no:
        note(LOG, asked=f"{call.method} {call.path}", who=who, source=call.address, answer=no.code, why=no.why)
        raise
    note(LOG, asked=f"{call.method} {call.path}", who=who, by=said.get("azp"), source=call.address, answer=200)
    if call.path == "/records":
        return {"records": [{"id": n, "title": t} for n, t in enumerate(("Holiday calendar", "Office plan", "Suppliers"), 1)], "for": who}
    return {"salary": 40000 + 100 * int(hashlib.sha256(who.encode()).hexdigest()[:2], 16), "for": who}   # made up, and each person sees their own


if __name__ == "__main__":
    keep_fresh()
    print("records-api is ready", flush=True)
    serve(answer, callers="/lab/identity-root.pem", known=None)
