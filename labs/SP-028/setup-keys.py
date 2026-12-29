"""A signing key for the statements about jobs, made in the key service. The token service may sign with it and change it, and nobody can take it out."""

import json
import pathlib
import ssl
import sys
import urllib.error
import urllib.request

TRUST = ssl.create_default_context(cafile="/keys/certs/ca.pem")
TRUST.load_cert_chain("/keys/people/mei.pem", "/keys/people/mei-key.pem")


def call(method, path, body=None, token=None, fine=()):
    request = urllib.request.Request("https://keys.osa.test:8200/v1/" + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                     headers={"X-Vault-Namespace": "workloads", **({"X-Vault-Token": token} if token else {})})
    try:
        with urllib.request.urlopen(request, context=TRUST, timeout=15) as answer:
            return json.loads(answer.read() or "{}")
    except urllib.error.HTTPError as error:
        if error.code in fine:
            return {}
        sys.exit(f"{method} {path}: {error.code} {error.read().decode()[:300]}")


mei = call("POST", "auth/cert/login", {"name": "mei"})["auth"]["client_token"]
if "tokens" not in call("GET", "auth/cert/certs?list=true", token=mei)["data"]["keys"]:
    call("POST", "transit/keys/job-statements", {"type": "ecdsa-p384"}, mei)
    call("POST", "sys/policies/acl/tokens", {"policy": 'path "transit/sign/job-statements/*" { capabilities = ["update"] }\npath "transit/keys/job-statements" { capabilities = ["read"] }\npath "transit/keys/job-statements/rotate" { capabilities = ["update"] }'}, mei)
    call("POST", "auth/cert/certs/tokens", {"certificate": pathlib.Path("/keys/certs/identity-root.pem").read_text(), "allowed_uri_sans": ["spiffe://osa.test/tokens"],
                                            "token_policies": ["tokens"], "token_ttl": "2m", "token_max_ttl": "2m"}, mei)
print("statements about jobs are signed with a key that stays in the key service")
