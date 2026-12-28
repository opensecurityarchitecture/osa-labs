"""
Two custodians put the gate in place: from here on, the workflow alone may change who may do what in the key service.
The same act lifts a freeze. Runs in the administration zone. Each custodian signs in by name and gives one part of the key.
"""

import pathlib
import sys

from custodians import KEYS, call, together

RULES = pathlib.Path("/rules")

with together(sys.argv[1:]) as (root, names):  # name one custodian, to try it with fewer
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
print(f"{names} put the gate in place: only the workflow can change a rule")
