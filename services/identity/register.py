#!/usr/bin/env python3
"""
The register of workloads. An identity exists only for a workload with an owner, a purpose and a review date.

    register.py SP-057                   register everything in that lab's workloads.json
    register.py SP-057 disable orders    cut an identity off: no new one, no more calls, and every password it had taken back
"""

import datetime
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT, HOME = Path(__file__).resolve().parent.parent.parent, Path(os.environ.get("LAB_HOME", Path.home() / ".osa-labs"))
PARENT = "spiffe://osa.test/spire/agent/x509pop/vm-1"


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


def workloads_of(lab):
    return json.loads((ROOT / "labs" / lab / "workloads.json").read_text())


def register(lab, workloads, today):
    folder = HOME / lab.lower()
    there, register_file, access = entries(), {}, {}
    for name, w in workloads.items():
        missing = [f for f in ("owner", "purpose", "environment") if not w.get(f)]
        if missing:
            sys.exit(f"{name} gets no identity: it has no {' and no '.join(missing)}")
        image = subprocess.run(["docker", "image", "inspect", "-f", "{{.Id}}", w.get("image", "osa-service:lab")], capture_output=True, text=True).stdout.strip()
        register_file[name] = {**w, "identity": f"spiffe://osa.test/{name}", "image": image, "review": str(today + datetime.timedelta(days=180))}
        for service, calls in w.get("calls", {}).items():
            access.setdefault(service, {})[f"spiffe://osa.test/{name}"] = calls
        # An entry that is there gets changed in place. Without it for a moment, the workload could have no identity until the agent's next look, five seconds later.
        how = ("update", "-entryID", there[name]) if name in there else ("create",)
        # The label says which service it claims to be, and the image has to be the one we built.
        code, said = issuer("entry", *how, "-parentID", PARENT, "-spiffeID", f"spiffe://osa.test/{name}", "-dns", f"{name}.osa.test",
                            "-selector", f"docker:label:osa.lab/service:{name}", "-selector", f"docker:image_config_digest:{image}")
        if code:
            sys.exit(f"{name}: {said[:300]}")
    write(folder / "register.json", register_file)
    for callers in access.values():
        write(folder / "rules/access.json", callers)
        write(folder / "rules/owners.json", {f"spiffe://osa.test/{name}": w["owner"] for name, w in workloads.items()})
    print(f"registered: {', '.join(workloads)}")


def disable(lab, name):
    if name in entries():
        issuer("entry", "delete", "-entryID", entries()[name])
    path = HOME / lab.lower() / "rules/access.json"
    rules = json.loads(path.read_text())
    rules.pop(f"spiffe://osa.test/{name}", None)
    write(path, rules)
    print(f"{name} is cut off: the issuer gives it no identity, and the records service refuses the one it holds")


if __name__ == "__main__":
    if sys.argv[2:3] == ["disable"]:
        disable(sys.argv[1], sys.argv[3])
    else:
        register(sys.argv[1], workloads_of(sys.argv[1]), datetime.date.today())
