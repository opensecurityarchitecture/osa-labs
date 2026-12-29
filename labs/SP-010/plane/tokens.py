"""Checks what the sign-in service signed: who it is from, who it is for, whether it is still good, and that nothing in it was changed."""

import base64
import json
import subprocess
import tempfile
import time
from pathlib import Path

from common import No
from keycloak import LOGIN, REALM, send, unpacked

ISSUER = f"{LOGIN}/realms/{REALM}"
START = bytes.fromhex("3076301006072a8648ce3d020106052b81040022036200") + b"\x04"   # what comes before the two halves of a public key on P-384
kept = {"keys": {}, "at": 0}


def keys(fresh=False):
    """The service's public keys. They are asked for again when a key is new, and at least every twenty seconds, so a key that was withdrawn stops counting."""
    if fresh or time.time() - kept["at"] > 20:
        got = json.loads(send(f"{ISSUER}/protocol/openid-connect/certs")[0])["keys"]
        kept.update(at=time.time(), keys={k["kid"]: k for k in got if k.get("crv") == "P-384" and k.get("use") == "sig"})
    return kept["keys"]


def number(value):   # openssl wants the two halves of a signature as numbers in DER
    value = value.lstrip(b"\0") or b"\0"
    value = b"\0" + value if value[0] & 0x80 else value
    return b"\x02" + bytes([len(value)]) + value


def fits(text, raw, x, y):
    """Whether a signature belongs to a text and a key on P-384."""
    halves = number(raw[:48]) + number(raw[48:])
    with tempfile.TemporaryDirectory() as folder:
        Path(folder, "signature").write_bytes(b"\x30" + bytes([len(halves)]) + halves)
        Path(folder, "key.pem").write_text("-----BEGIN PUBLIC KEY-----\n" + base64.encodebytes(START + unpacked(x) + unpacked(y)).decode() + "-----END PUBLIC KEY-----\n")
        return subprocess.run(["openssl", "dgst", "-sha384", "-verify", f"{folder}/key.pem", "-signature", f"{folder}/signature"], input=text.encode(), capture_output=True, timeout=10).returncode == 0


def genuine(token, audience, nonce=None):
    try:
        head, claims, signature = token.split(".")
        kind, said, raw = json.loads(unpacked(head)), json.loads(unpacked(claims)), unpacked(signature)
        if kind["alg"] != "ES384" or len(raw) != 96:
            raise ValueError
    except (ValueError, KeyError, TypeError):
        raise No(401, "that isn't a token of our sign-in service") from None
    key = keys().get(kind.get("kid")) or keys(fresh=time.time() - kept["at"] > 2).get(kind.get("kid"))
    if not key:
        raise No(401, "it was signed with a key that isn't in use")
    if not fits(f"{head}.{claims}", raw, key["x"], key["y"]):
        raise No(401, "its signature doesn't match")
    if said.get("iss") != ISSUER:
        raise No(401, "it is from somebody else")
    if audience not in (said["aud"] if isinstance(said.get("aud"), list) else [said.get("aud")]):
        raise No(401, f"it was issued for {said.get('aud')}, not for {audience}")
    if not said["iat"] - 10 <= time.time() < said.get("exp", said["iat"] + 120):
        raise No(401, "it has run out")
    if nonce is not None and said.get("nonce") != nonce:
        raise No(401, "it answers another sign-in")
    return said
