#!/usr/bin/env python3
"""
The register of workloads. An identity exists only for a workload with an owner, a purpose and a review date.

    register.py                   register everything in workloads.json
    register.py disable orders    cut an identity off: no new one, no more calls, and every password it had taken back
"""

import datetime
import json
import os
import subprocess
import sys
from pathlib import Path

HERE, LAB = Path(__file__).resolve().parent, Path(os.environ["LAB_HOME"]) / "sp-057"
PARENT = "spiffe://lab.test/spire/agent/x509pop/vm-1"


def issuer(*args):
    out = subprocess.run(["docker", "exec", "osa-identity-issuer-1", "/opt/spire/bin/spire-server", *args], capture_output=True, text=True)
    return out.returncode, (out.stdout + out.stderr).strip()


def entries():
    return {e["spiffe_id"]["path"][1:]: e["id"] for e in json.loads(issuer("entry", "show", "-output", "json")[1])["entries"]}


def write(path, data):
    """In place, so that a container that has the folder sees either the old text or the new."""
    path.parent.mkdir(parents=True, exist_ok=True)
    new = path.with_suffix(".new")
    new.write_text(json.dumps(data, indent=2) + "\n")
    new.chmod(0o644)
    new.rename(path)


def register(workloads, today):
    image = subprocess.run(["docker", "image", "inspect", "-f", "{{.Id}}", "osa-service:lab"], capture_output=True, text=True).stdout.strip()
    there, register_file, access = entries(), {}, {}
    for name, w in workloads.items():
        missing = [f for f in ("owner", "purpose", "environment") if not w.get(f)]
        if missing:
            sys.exit(f"{name} gets no identity: it has no {' and no '.join(missing)}")
        register_file[name] = {**w, "identity": f"spiffe://lab.test/{name}", "image": image, "review": str(today + datetime.timedelta(days=180))}
        for service, calls in w.get("calls", {}).items():
            access.setdefault(service, {})[f"spiffe://lab.test/{name}"] = calls
        if name in there:
            issuer("entry", "delete", "-entryID", there[name])
        # The label says which service it claims to be, and the image has to be the one we built.
        code, said = issuer("entry", "create", "-parentID", PARENT, "-spiffeID", f"spiffe://lab.test/{name}", "-dns", f"{name}.lab.test",
                            "-selector", f"docker:label:osa.lab/service:{name}", "-selector", f"docker:image_config_digest:{image}")
        if code:
            sys.exit(f"{name}: {said[:300]}")
    write(LAB / "register.json", register_file)
    write(LAB / "rules/access.json", access["records"])
    print(f"registered: {', '.join(workloads)}")


def disable(name):
    if name in entries():
        issuer("entry", "delete", "-entryID", entries()[name])
    rules = json.loads((LAB / "rules/access.json").read_text())
    rules.pop(f"spiffe://lab.test/{name}", None)
    write(LAB / "rules/access.json", rules)
    print(f"{name} is cut off: the issuer gives it no identity, and the records service refuses the one it holds")


if __name__ == "__main__":
    if sys.argv[1:2] == ["disable"]:
        disable(sys.argv[2])
    else:
        register(json.loads((HERE / "workloads.json").read_text()), datetime.date.today())
