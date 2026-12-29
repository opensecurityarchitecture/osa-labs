"""
Two custodians make an area of its own for the shop's website: accounts in its database that last minutes, and the secret behind its sessions.
The shop may read that secret and ask for an account. The administrator may replace every key, and can read none of them.
"""

import json
import pathlib
import secrets

from custodians import KEYS, call, together

AREA, ROOT = "shopfront", (KEYS / "certs/identity-root.pem").read_text()
SHOP = """path "database/creds/shopfront" { capabilities = ["read"] }
path "secret/data/session" { capabilities = ["read"] }"""
ADMIN = """path "secret/data/session" { capabilities = ["create", "update"] }
path "database/rotate-root/shop" { capabilities = ["update"] }
path "sys/leases/revoke-prefix/database/creds/shopfront" { capabilities = ["update", "sudo"] }"""

with together() as (root, names):
    call("POST", f"sys/namespaces/{AREA}", {}, root, fine=(400,))   # 400: it is there already
    for engine, what in {"database": {"type": "database"}, "secret": {"type": "kv", "options": {"version": "2"}}}.items():
        call("POST", f"sys/mounts/{engine}", what, root, AREA, fine=(400,))
    first = pathlib.Path("/out/password")
    if first.exists():
        call("POST", "database/config/shop", {
            "plugin_name": "postgresql-database-plugin", "allowed_roles": ["shopfront"], "username": "keys", "password": first.read_text().strip(),
            "connection_url": "postgresql://{{username}}:{{password}}@store-db.osa.test:5432/shop?sslmode=verify-full&sslrootcert=/lab/certs/ca.pem",
            "password_authentication": "scram-sha-256"}, root, AREA)
        call("POST", "database/rotate-root/shop", {}, root, AREA)   # the key service changes its own password, and now nobody else knows it
        first.unlink()
    call("POST", "database/roles/shopfront", {
        "db_name": "shop", "default_ttl": "5m", "max_ttl": "5m",
        "creation_statements": ["""CREATE ROLE "{{name}}" LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}' IN ROLE shop_app"""],
        "revocation_statements": ["""SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '{{name}}'""", """DROP ROLE IF EXISTS "{{name}}\""""]}, root, AREA)
    if not call("GET", "secret/data/session", token=root, area=AREA, fine=(404,)):
        call("POST", "secret/data/session", {"data": {"value": secrets.token_hex(32)}}, root, AREA)
    call("POST", "sys/auth/cert", {"type": "cert"}, root, AREA, fine=(400,))
    for name, policy, who in (("shopfront", SHOP, {"certificate": ROOT, "allowed_uri_sans": ["spiffe://osa.test/shopfront"]}),
                              ("site-admin", ADMIN, {"certificate": (KEYS / "certs/ca.pem").read_text(), "allowed_common_names": ["mei"]})):
        call("PUT", f"sys/policies/acl/{name}", {"policy": policy}, root, AREA)
        call("POST", f"auth/cert/certs/{name}", {**who, "token_policies": [name], "token_ttl": "2m", "token_max_ttl": "2m"}, root, AREA)
print(json.dumps({"area": AREA, "made by": names}))
