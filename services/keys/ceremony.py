"""
The key ceremony: makes the lab's root key inside the key service, cuts the key that opens the service in three, and writes the log.
It is safe to run again: when the service has restarted, two custodians open it. Runs in the administration zone.
"""

import hashlib
import json
import pathlib
import ssl
import sys
import time
import urllib.error
import urllib.request

KEYS, LOG = pathlib.Path("/keys"), pathlib.Path("/evidence/ceremony.json")
TRUST = ssl.create_default_context(cafile=KEYS / "certs/ca.pem")


def call(method, path, body=None, token=None, fine=(), raw=False, area=""):
    request = urllib.request.Request("https://keys.osa.test:8200/v1/" + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                     headers={"X-Vault-Namespace": area, **({"X-Vault-Token": token} if token else {})})
    try:
        with urllib.request.urlopen(request, context=TRUST, timeout=15) as answer:
            text = answer.read().decode()
            return text if raw else json.loads(text or "{}")
    except urllib.error.HTTPError as error:
        if error.code in fine:
            return {}
        sys.exit(f"{method} {path}: {error.code} {error.read().decode()[:300]}")


def wait(ready):
    for _ in range(60):
        try:
            if ready():
                return
        except (urllib.error.URLError, OSError):
            pass
        time.sleep(0.5)
    sys.exit("the key service doesn't answer: docker logs osa-keys-keys-1")


wait(lambda: "sealed" in call("GET", "sys/seal-status"))
root = None
if not call("GET", "sys/seal-status")["initialized"]:
    made = call("PUT", "sys/init", {"secret_shares": 3, "secret_threshold": 2})
    for n, share in enumerate(made["keys_base64"], 1):
        (KEYS / f"custodians/{n}").write_text(share)
    root = made["root_token"]
if call("GET", "sys/seal-status")["sealed"]:
    for n in (1, 2):
        call("PUT", "sys/unseal", {"key": (KEYS / f"custodians/{n}").read_text()})
    wait(lambda: call("GET", "sys/leader", fine=(503,)).get("leader_address"))
    print("two custodians opened the key service")
if root:
    def do(method, path, body=None, area=""):
        return call(method, path, body, root, area=area)

    do("POST", "sys/mounts/pki", {"type": "pki", "config": {"max_lease_ttl": "2160h"}})
    made = do("POST", "pki/root/generate/internal", {"common_name": "OSA labs identity root", "key_type": "ec", "key_bits": 384, "ttl": "2160h"})["data"]
    do("POST", "sys/mounts/signing", {"type": "transit"})  # the identity service's signing keys
    do("POST", "sys/mounts/transit", {"type": "transit"})  # keys that a service may use and never sees
    do("POST", "transit/keys/cluster", {"type": "aes256-gcm96"})  # wraps the key of the cluster's database
    # Workloads get their passwords in an area of their own. Whoever writes the rules there can't reach the keys above.
    do("POST", "sys/namespaces/workloads", {})
    do("POST", "sys/mounts/database", {"type": "database"}, "workloads")
    lab = (KEYS / "certs/ca.pem").read_text()
    for area, people in {"": {"identity.osa.test": "identity-issuer", "mei": "platform-engineer", "nia": "custodian", "sol": "custodian", "cluster": "cluster"},
                         "workloads": {"mei": "platform-engineer", "omar": "security-operations", "ravi": "developer", "ana": "developer"}}.items():
        do("POST", "sys/auth/cert", {"type": "cert"}, area)
        for rules in pathlib.Path("/policies", area or "root").glob("*.hcl"):
            do("PUT", f"sys/policies/acl/{rules.stem}", {"policy": rules.read_text()}, area)
        for name, role in people.items():
            do("POST", f"auth/cert/certs/{name.split('.')[0]}", {"certificate": lab, "allowed_common_names": [name], "token_policies": [role], "token_ttl": "1h"}, area)
    do("POST", "auth/token/revoke-self")  # from here on nobody holds a key to everything
    der = ssl.PEM_cert_to_DER_cert(made["certificate"])
    LOG.write_text(json.dumps({"when": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "script": hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),
                               "custodians": ["nia", "sol"], "shares": 3, "needed": 2, "root": "OSA labs identity root", "fingerprint": hashlib.sha256(der).hexdigest()}, indent=2) + "\n")
    print("the root key is made and its log is written")
(KEYS / "certs/identity-root.pem").write_text(call("GET", "pki/ca/pem", raw=True).strip() + "\n")  # public, for everyone who checks an identity
