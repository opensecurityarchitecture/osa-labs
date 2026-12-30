"""What up.sh and afresh.sh need: the accounts of the log store, the registry of the first day with the hash of each tool, and a signed release for each agent."""

import base64
import hashlib
import json
import secrets
import shutil
import subprocess
import sys
from pathlib import Path

HERE, L = Path(__file__).resolve().parent, Path(sys.argv[1])
if not (L / "store/accounts.json").exists():
    keys = {who: secrets.token_hex(24) for who in ("keeper", "gateway", "reader")}
    (L / "store/keeper.env").write_text(f"ROOT_ACCESS_KEY=keeper\nROOT_SECRET_KEY={keys['keeper']}\n")
    for who in ("gateway", "reader"):
        (L / f"store/{who}.key").write_text(keys[who])
    (L / "keys/tool-gateway/store.key").write_text(keys["gateway"])
    (L / "store/accounts.json").write_text(json.dumps(keys))
if not (L / "old/ravi.key").exists():
    (L / "old/ravi.key").write_text(secrets.token_hex(16) + "\n")
servers, registry = json.loads((HERE / "tools.json").read_text()), json.loads((HERE / "registry.json").read_text())
for place in ("ours", "supplier"):
    (L / "tools" / place / "tools.json").write_text(json.dumps(servers, indent=1))
for name, tool in registry["tools"].items():
    if text := servers.get(tool["server"], {}).get(name):
        tool.update(sha256=hashlib.sha256(json.dumps(text, sort_keys=True).encode()).hexdigest(), definition=text, approved="noor, with the lab")
(L / "lab/registry.json").write_text(json.dumps(registry, indent=1))
for name, words in (("note", "It should arrive before noon."), ("news", "Our vans now drive on Saturdays as well."), ("rules", "Parcels up to 30 kg.")):
    (L / "tools/supplier" / f"{name}.txt").write_text(words + "\n")
policy = (HERE / "policy/gateway.rego").read_bytes()
(L / "policy/gateway.rego").write_bytes(policy)
for name, about in registry["agents"].items():
    folder = L / "releases" / name
    folder.mkdir(parents=True, exist_ok=True)
    shutil.copy(HERE / "agents" / name / "prompt.txt", folder / "prompt.txt")
    text = json.dumps({"agent": name, "version": 3, "prompt": hashlib.sha256((folder / "prompt.txt").read_bytes()).hexdigest(), "policy": hashlib.sha256(policy).hexdigest(), "tools": about["tools"], "limits": about["limits"], "tested": "with orders hidden in tickets, pages and answers"}, indent=1).encode()
    (folder / "release.json").write_bytes(text)
    (folder / "release.sig").write_text(base64.b64encode(subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(L / "keys/pipeline/release.pem")], input=text, capture_output=True, check=True).stdout).decode())
