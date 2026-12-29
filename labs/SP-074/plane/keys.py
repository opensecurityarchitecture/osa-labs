"""This site's own copy of the key service. Both sites hold the same two keys, each under its own policy, so either site can open what the other one stored."""

import base64
import time

from common import SITE, call

AT = f"https://keys-{SITE}.osa.test:8200/v1/"
token, until = None, 0


def ask(path, body=None):
    global token, until
    if time.time() > until:
        got = call(AT + "auth/cert/login", "POST", {"name": "service"})["auth"]
        token, until = got["client_token"], time.time() + got["lease_duration"] / 2
    return call(AT + path, "GET" if body is None else "POST", body, {"X-Vault-Token": token})


def b64(data):
    return base64.b64encode(data.encode() if isinstance(data, str) else data).decode()


def seal(text):
    return ask("transit/encrypt/bookings", {"plaintext": b64(text)})["data"]["ciphertext"]


def unseal(text):
    return base64.b64decode(ask("transit/decrypt/bookings", {"ciphertext": text})["data"]["plaintext"]).decode()


def sign(text):
    return ask("transit/sign/tokens", {"input": b64(text)})["data"]["signature"]


verified = {}


def genuine(text, signature):
    """A signature that this copy has checked once is remembered, so that a read needs no key service."""
    if (text, signature) not in verified:
        verified[text, signature] = ask("transit/verify/tokens", {"input": b64(text), "signature": signature})["data"]["valid"]
    return verified[text, signature]
