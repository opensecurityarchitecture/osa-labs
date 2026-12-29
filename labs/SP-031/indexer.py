"""Accounts in the detection engine for two programs: one that reads findings, and one that puts rules live. Nobody else gets one."""

import os
import secrets
import sys
from pathlib import Path

sys.path.insert(0, f"{os.environ['ROOT']}/soc")
from load import call  # noqa: E402

FOLDER, API = Path(os.environ["LAB_HOME"]) / "sp-031/indexer", "_plugins/_security/api"
call("PUT", f"{API}/roles/osa-findings", {"cluster_permissions": ["cluster_composite_ops_ro"], "index_permissions": [{"index_patterns": ["wazuh-findings-v5-*", ".ds-wazuh-findings-v5-*"], "allowed_actions": ["read", "search"]}]})
for name, roles in {"automation": ["osa-findings"], "pipeline": ["all_access"]}.items():
    file = FOLDER / f"{name}.env"
    if not file.exists():
        password = secrets.token_hex(16) + "Aa1."
        call("PUT", f"{API}/internalusers/{name}", {"password": password, "opendistro_security_roles": roles})
        file.write_text(f"INDEXER_USER={name}:{password}\n")
print("two programs have an account in the detection engine")
