"""What up.sh needs once: the accounts of the evidence store, and the hashes of each server's release."""

import hashlib
import json
import secrets
import sys
from pathlib import Path

L = Path(sys.argv[1])
if not (L / "store/accounts.json").exists():
    keys = {who: secrets.token_hex(24) for who in ("keeper", "collector", "analyst")}
    (L / "store/keeper.env").write_text(f"ROOT_ACCESS_KEY=keeper\nROOT_SECRET_KEY={keys['keeper']}\n")
    for who, at in (("collector", "containment"), ("analyst", "workspace")):
        (L / f"store/{who}.key").write_text(keys[who])
        (L / f"keys/{at}/store.key").write_text(keys[who])
    (L / "store/accounts.json").write_text(json.dumps(keys))
for server in (L / "clean").iterdir():
    (server / "settings/released.json").write_text(json.dumps({p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted((server / "programs").iterdir())}, indent=1))
