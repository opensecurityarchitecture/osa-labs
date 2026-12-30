#!/usr/bin/env python3
"""What `up` and the tests of SP-049 do beside the containers.

    helpers.py limits LIST KEY           adds the AI's row to the signed list of SP-031, and signs it again with the manager's key
    helpers.py first STORE KEY NAME FILE HASH    writes the first version of the register, signed by the manager
    helpers.py people PEOPLE OUT         the names that a model never sees
"""

import base64
import json
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "plane"))
from shared import canonical  # noqa: E402

ROW = {"AI may isolate": ["laptop-2"], "other programs": {"ai-gate": ["isolate"]}, "larger actions": {"segment": "paul", "vital": "grace", "ask": ["paul", "grace"], "nobody answers": "the next person is asked. Nothing is approved by waiting"}}


def sign(data, key):
    return base64.b64encode(subprocess.run(["openssl", "dgst", "-sha384", "-sign", key], input=data, capture_output=True, check=True).stdout).decode()


def limits(file, key):
    path = Path(file)
    rules = json.loads(path.read_text())
    if {k: rules.get(k) for k in ROW} != ROW:
        text = json.dumps(rules | ROW, indent=2) + "\n"
        path.write_text(text)
        path.with_suffix(".sig").write_text(sign(text.encode(), key))


def first(store, key, name, file, digest):
    path, content = Path(store), json.loads((HERE / "version.json").read_text())
    content["prompt"] = (HERE / "AGENTS.md").read_text().split("-->\n", 1)[1].strip()   # without the licence and the notes above it
    content["models"]["local"] = {"name": name, "file": file, "sha256": digest}
    have = json.loads(path.read_text()) if path.exists() else None
    if have and have["versions"][0]["signed"]["content"]["models"]["local"] == content["models"]["local"]:
        return
    version = {"number": 1, "by": "yara", "why": "The first version", "content": content, "replay": {"passed": True, "at": "before the lab"}}
    path.write_text(json.dumps({"current": 1, "changes": [], "versions": [{"signed": version, "approved by": "grace", "signature": sign(canonical(version), key), "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}]}, indent=1))


def people(source, out):
    Path(out).write_text(json.dumps([p for p in json.loads(Path(source).read_text()) if "-" not in p]))


if __name__ == "__main__":
    {"limits": limits, "first": first, "people": people}[sys.argv[1]](*sys.argv[2:])
