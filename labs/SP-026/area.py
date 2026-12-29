"""
Two custodians make an area of its own for the card systems. It stands in for the hardware module: the key for the stored numbers and the one for the
terminals are made inside, nobody can take them out, and each program may do the one thing that it needs.
"""

import json
import pathlib

from custodians import KEYS, call, together

AREA, ROOT = "cards", (KEYS / "certs/identity-root.pem").read_text()
MAY = {
    "vault": """path "database/creds/card-vault" { capabilities = ["read"] }
path "transit/encrypt/card-numbers" { capabilities = ["update"] }
path "transit/decrypt/card-numbers" { capabilities = ["update"] }""",
    "card-payments": """path "transit/decrypt/terminals" { capabilities = ["update"] }"""}

with together() as (root, names):
    call("POST", f"sys/namespaces/{AREA}", {}, root, fine=(400,))   # 400: it is there already
    for engine in ("database", "transit"):
        call("POST", f"sys/mounts/{engine}", {"type": engine}, root, AREA, fine=(400,))
    for key, kind in (("card-numbers", "aes256-gcm96"), ("terminals", "rsa-4096")):
        if not call("GET", f"transit/keys/{key}", token=root, area=AREA, fine=(404,)):
            call("POST", f"transit/keys/{key}", {"type": kind, "exportable": False, "allow_plaintext_backup": False}, root, AREA)
    seen = call("GET", "transit/keys/terminals", token=root, area=AREA)
    pathlib.Path("/out/terminals.pem").write_text(seen["keys"][str(seen["latest_version"])]["public_key"])
    first = pathlib.Path("/out/password")
    if first.exists():
        call("POST", "database/config/vault", {
            "plugin_name": "postgresql-database-plugin", "allowed_roles": ["card-vault"], "username": "keys", "password": first.read_text().strip(),
            "connection_url": "postgresql://{{username}}:{{password}}@vault-db.osa.test:5432/vault?sslmode=verify-full&sslrootcert=/lab/certs/ca.pem",
            "password_authentication": "scram-sha-256"}, root, AREA)
        call("POST", "database/rotate-root/vault", {}, root, AREA)   # the key service changes its own password, and now nobody else knows it
        first.unlink()
    call("POST", "database/roles/card-vault", {
        "db_name": "vault", "default_ttl": "5m", "max_ttl": "5m",
        "creation_statements": ["""CREATE ROLE "{{name}}" LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}' IN ROLE vault_app"""],
        "revocation_statements": ["""SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '{{name}}'""", """DROP ROLE IF EXISTS "{{name}}\""""]}, root, AREA)
    call("POST", "sys/auth/cert", {"type": "cert"}, root, AREA, fine=(400,))
    for name, policy in MAY.items():
        call("PUT", f"sys/policies/acl/{name}", {"policy": policy}, root, AREA)
        call("POST", f"auth/cert/certs/{name}", {"certificate": ROOT, "allowed_uri_sans": [f"spiffe://osa.test/{name}"], "token_policies": [name], "token_ttl": "2m", "token_max_ttl": "2m"}, root, AREA)
print(json.dumps({"area": AREA, "made by": names}))
