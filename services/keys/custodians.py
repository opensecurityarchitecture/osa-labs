"""
Two custodians open the key service's top level for one piece of work. Each signs in by name and gives one part of the key. The token that
comes out of it is given back when the work is done. Runs in the administration zone, with /keys and /evidence mounted.
"""

import base64
import contextlib
import json
import pathlib
import ssl
import sys
import urllib.error
import urllib.request

KEYS = pathlib.Path("/keys")


def call(method, path, body=None, token=None, area="", who=None, fine=()):
    trust = ssl.create_default_context(cafile=KEYS / "certs/ca.pem")
    if who:
        trust.load_cert_chain(KEYS / f"people/{who}.pem", KEYS / f"people/{who}-key.pem")
    request = urllib.request.Request("https://keys.lab.test:8200/v1/" + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                     headers={"X-Vault-Namespace": area, **({"X-Vault-Token": token} if token else {})})
    try:
        with urllib.request.urlopen(request, context=trust, timeout=15) as answer:
            got = json.loads(answer.read() or "{}")
            return got.get("data") or got
    except urllib.error.HTTPError as error:
        if error.code in fine:
            return {}
        sys.exit(f"{method} {path}: {error.code} {error.read().decode()[:300]}")


@contextlib.contextmanager
def together(custodians=None):
    custodians = custodians or json.loads(pathlib.Path("/evidence/ceremony.json").read_text())["custodians"]
    signed_in = {who: call("POST", "auth/cert/login", {"name": who}, who=who)["auth"]["client_token"] for who in custodians}
    first = signed_in[custodians[0]]
    call("DELETE", "sys/generate-root-token/attempt", token=first)
    attempt = call("POST", "sys/generate-root-token/attempt", {}, first)
    for number, who in enumerate(custodians, 1):
        state = call("POST", "sys/generate-root-token/update", {"nonce": attempt["nonce"], "key": (KEYS / f"custodians/{number}").read_text()}, signed_in[who])
    if not state["complete"]:
        call("DELETE", "sys/generate-root-token/attempt", token=first)
        sys.exit(f"{' and '.join(custodians)}: {state['progress']} of {state['required']} parts. It takes two custodians")
    sealed = state.get("encoded_token") or state["encoded_root_token"]
    root = bytes(a ^ b for a, b in zip(base64.b64decode(sealed + "=" * (-len(sealed) % 4)), attempt["otp"].encode())).decode()
    try:
        yield root, " and ".join(custodians)
    finally:
        call("POST", "auth/token/revoke-self", {}, root)
