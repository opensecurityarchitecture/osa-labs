"""A signing key for releases, made in the key service. The signer may sign with it and read its public half. Nobody can take it out."""

import json
import pathlib
import ssl
import sys
import urllib.error
import urllib.request

TRUST = ssl.create_default_context(cafile="/keys/certs/ca.pem")
TRUST.load_cert_chain("/keys/people/mei.pem", "/keys/people/mei-key.pem")


def call(method, path, body=None, token=None, fine=()):
    request = urllib.request.Request("https://keys.lab.test:8200/v1/" + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                     headers={"X-Vault-Namespace": "workloads", **({"X-Vault-Token": token} if token else {})})
    try:
        with urllib.request.urlopen(request, context=TRUST, timeout=15) as answer:
            return json.loads(answer.read() or "{}")
    except urllib.error.HTTPError as error:
        if error.code in fine:
            return {}
        sys.exit(f"{method} {path}: {error.code} {error.read().decode()[:300]}")


mei = call("POST", "auth/cert/login", {"name": "mei"})["auth"]["client_token"]
if "release-signer" not in call("GET", "auth/cert/certs?list=true", token=mei)["data"]["keys"]:
    call("POST", "sys/mounts/transit", {"type": "transit"}, mei, fine=(400,))
    call("POST", "transit/keys/release", {"type": "ecdsa-p384"}, mei)
    call("POST", "sys/policies/acl/release-signer", {"policy": 'path "transit/keys/release" { capabilities = ["read"] }\npath "transit/sign/release" { capabilities = ["update"] }\npath "transit/sign/release/*" { capabilities = ["update"] }'}, mei)
    call("POST", "auth/cert/certs/release-signer", {"certificate": pathlib.Path("/keys/certs/identity-root.pem").read_text(), "allowed_uri_sans": ["spiffe://lab.test/release-signer"],
                                                    "token_policies": ["release-signer"], "token_ttl": "2m", "token_max_ttl": "2m"}, mei)
got = call("GET", "transit/keys/release", token=mei)["data"]
pathlib.Path("/out/release.pub").write_text(got["keys"][str(got["latest_version"])]["public_key"].strip() + "\n")
print("releases are signed with a key that stays in the key service")
