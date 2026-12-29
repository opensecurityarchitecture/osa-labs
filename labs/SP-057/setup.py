"""
What the platform engineer sets up for this lab in the key service: an account for each reader that lasts minutes, and who may have one.
Runs in the administration zone, signed in with Mei's certificate.
"""

import json
import pathlib
import ssl
import sys
import urllib.error
import urllib.request

TRUST = ssl.create_default_context(cafile="/keys/certs/ca.pem")
TRUST.load_cert_chain("/keys/people/mei.pem", "/keys/people/mei-key.pem")


def call(method, path, body=None, token=None):
    request = urllib.request.Request("https://keys.osa.test:8200/v1/" + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                     headers={"X-Vault-Namespace": "workloads", **({"X-Vault-Token": token} if token else {})})
    try:
        with urllib.request.urlopen(request, context=TRUST, timeout=15) as answer:
            return json.loads(answer.read() or "{}")
    except urllib.error.HTTPError as error:
        sys.exit(f"{method} {path}: {error.code} {error.read().decode()[:300]}")


mei = call("POST", "auth/cert/login", {"name": "mei"})["auth"]["client_token"]
first = pathlib.Path("/first/password")
if not first.exists() and "records" in call("GET", "auth/cert/certs?list=true", token=mei)["data"]["keys"]:
    sys.exit(print("the records service may still ask for its database account"))  # set up before. From then on SP-071's gate may own the rules
if first.exists():
    call("POST", "database/config/shop", {
        "plugin_name": "postgresql-database-plugin", "allowed_roles": ["records"], "username": "keys", "password": first.read_text().strip(),
        "connection_url": "postgresql://{{username}}:{{password}}@db.osa.test:5432/shop?sslmode=verify-full&sslrootcert=/lab/certs/ca.pem",
        "password_authentication": "scram-sha-256"}, mei)
    call("POST", "database/rotate-root/shop", {}, mei)  # the key service changes its own password, and now nobody else knows it
    first.unlink()
call("POST", "database/roles/records", {
    "db_name": "shop", "default_ttl": "5m", "max_ttl": "5m",
    "creation_statements": ["""CREATE ROLE "{{name}}" LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}' IN ROLE records_read"""],
    "revocation_statements": ["""SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '{{name}}'""", """DROP ROLE IF EXISTS "{{name}}\""""]}, mei)
call("POST", "sys/policies/acl/records", {"policy": 'path "database/creds/records" { capabilities = ["read"] }'}, mei)
call("POST", "auth/cert/certs/records", {"certificate": pathlib.Path("/keys/certs/identity-root.pem").read_text(), "allowed_uri_sans": ["spiffe://osa.test/records"],
                                         "token_policies": ["records"], "token_ttl": "2m", "token_max_ttl": "2m"}, mei)
print("the records service may ask for a database account that lasts five minutes")
