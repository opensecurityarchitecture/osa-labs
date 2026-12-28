"""
Two custodians make an area of its own for the access platform: one signing key for the broker, and one for each tier. The keys are made in the
key service and stay there. A system trusts the key of its own tier only. The people who run the workloads' area have no way into this one.
"""

import json
import pathlib

from custodians import KEYS, call, together

SYSTEMS = json.loads(pathlib.Path("/rules/policy.json").read_text())["systems"]
CA = {"type": "ssh"}
PLAIN = {"key_type": "ca", "allow_user_certificates": True, "allow_user_key_ids": True, "allowed_critical_options": "", "ttl": "5m"}

with together() as (root, names):
    call("POST", "sys/namespaces/access", {}, root, fine=(400,))  # 400: it is there already
    engines = {"broker": ["open"], **{f"tier-{t}": [n for n, s in SYSTEMS.items() if s["tier"] == t] for t in (0, 1, 2)}}
    for name, may in engines.items():
        call("POST", f"sys/mounts/ssh-{name}", CA, root, "access", fine=(400,))
        if not call("GET", f"ssh-{name}/config/ca", token=root, area="access", fine=(400, 404)):  # a second one would shut out what the first has signed
            call("POST", f"ssh-{name}/config/ca", {"generate_signing_key": True, "key_type": "ecdsa-sha2-nistp384"}, root, "access")
        call("POST", f"ssh-{name}/roles/session", {**PLAIN, "allowed_users": ",".join(may), "allowed_extensions": "permit-pty", "default_extensions": {"permit-pty": ""},
                                                   "max_ttl": "4h" if name == "broker" else "5m"}, root, "access")
        if name != "broker":  # this certificate runs one command and opens no shell
            call("POST", f"ssh-{name}/roles/scan", {**PLAIN, "allowed_users": ",".join(f"scan-{s}" for s in may), "default_critical_options": {"force-command": "/usr/local/bin/admins"},
                                                    "ttl": "1m", "max_ttl": "1m"}, root, "access")
        public = call("GET", f"ssh-{name}/config/ca", token=root, area="access")["public_key"]
        pathlib.Path(f"/out/{name}.pub").write_text(public.strip() + "\n")
    call("PUT", "sys/policies/acl/access", {"policy": pathlib.Path("/rules/access.hcl").read_text()}, root, "access")
    call("POST", "sys/auth/cert", {"type": "cert"}, root, "access", fine=(400,))
    call("POST", "auth/cert/certs/access", {"certificate": (KEYS / "certs/identity-root.pem").read_text(), "allowed_uri_sans": ["spiffe://lab.test/access"], "token_policies": ["access"],
                                            "token_ttl": "2m", "token_max_ttl": "2m"}, root, "access")
print(f"{names} made an area for the access platform, with a signing key for each tier")
