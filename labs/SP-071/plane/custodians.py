"""
Two custodians put the gate in place: from here on, the workflow alone may change who may do what in the key service.
The same act lifts a freeze. Runs in the administration zone. Each custodian signs in by name and gives one part of the key.
"""

import base64
import json
import pathlib
import ssl
import sys
import urllib.error
import urllib.request

KEYS, RULES = pathlib.Path("/keys"), pathlib.Path("/rules")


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


custodians = json.loads(pathlib.Path("/evidence/ceremony.json").read_text())["custodians"]
if sys.argv[1:]:
    custodians = sys.argv[1:]  # to try it with fewer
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

# The people who run the workloads' area can see its rules, and no longer change them
call("PUT", "sys/policies/acl/platform-engineer", {"policy": (RULES / "platform-engineer.hcl").read_text()}, root, "workloads")
# What holds the workflow in sits one level above the area it works on. It has a way in of its own, so it can be shut out alone
for name in ("critical-actions", "oversight", "stop"):
    call("PUT", f"sys/policies/acl/{name}", {"policy": (RULES / f"{name}.hcl").read_text()}, root)
call("POST", "sys/auth/workflow", {"type": "cert"}, root, fine=(400,))  # 400: it is there already
issuer, people = ((KEYS / f"certs/{name}.pem").read_text() for name in ("identity-root", "ca"))
minutes = {"token_ttl": "2m", "token_max_ttl": "2m"}
call("POST", "auth/workflow/certs/critical-actions", {"certificate": issuer, "allowed_uri_sans": ["spiffe://lab.test/critical-actions"], "token_policies": ["critical-actions"], **minutes}, root)
call("POST", "auth/cert/certs/oversight", {"certificate": issuer, "allowed_uri_sans": ["spiffe://lab.test/oversight"], "token_policies": ["oversight"], **minutes}, root)
call("POST", "auth/cert/certs/omar", {"certificate": people, "allowed_common_names": ["omar"], "token_policies": ["stop"], "token_ttl": "1h"}, root)
call("POST", "auth/token/revoke-self", {}, root)
print(f"{' and '.join(custodians)} put the gate in place: only the workflow can change a rule")
