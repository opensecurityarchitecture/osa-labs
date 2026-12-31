"""Reads every compose file the way Docker does, and names each service that would open the box. ./lab box looks at the running containers, and this looks before anything runs.

    python3 .github/box.py [ROOT]
"""

import json
import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
os.environ.setdefault("LAB_HOME", "/lab")
sys.path.insert(0, str(HERE / "base"))
from box import NOWHERE, RIGHTS, WIDE  # noqa: E402

DOOR, AGENT = ("identity", "docker"), ("identity", "agent")   # what box.py calls osa-identity-docker-1 and osa-identity-agent-1
GIVEN = {"LAB_NET": "10.77", "LAB_UID": "1000", "LAB_GID": "1000", "DOCKER_GID": "999"}


def faults(where, name, s):
    mode = str(s.get("network_mode", ""))
    shares = mode.split(":")[0] in ("container", "service", "none")
    if (s.get("dns") or []) != ([] if shares else [NOWHERE]):
        yield "asks a name server that passes a lookup on" if not shares else "shares another's network, so it can't have a name server of its own"
    if s.get("privileged") or s.get("devices") or any("unconfined" in word for word in s.get("security_opt") or ()):
        yield "has rights on the machine"
    if more := {right.removeprefix("CAP_") for right in s.get("cap_add") or ()} - RIGHTS:
        yield f"has the right {', '.join(sorted(more))}"
    if s.get("pid") == "host" and ((where, name) != AGENT or s.get("cap_add")):
        yield "sees the machine's processes"
    if "host" in (mode, s.get("ipc"), s.get("uts"), s.get("userns_mode")):
        yield "stands on the machine itself"
    mounts = {str(v.get("source", "")).rstrip("/") or "/" for v in s.get("volumes") or () if v.get("type") == "bind"}
    if wide := mounts & WIDE:
        yield f"has the machine's {', '.join(sorted(wide))}"
    if any(m.endswith(("docker.sock", "containerd.sock")) for m in mounts) and not ((where, name) == DOOR and mode == "none" and str(s.get("user", "0")).split(":")[0] not in ("0", "root")):
        yield "holds Docker's socket"
    for port in s.get("ports") or ():
        if port.get("host_ip") not in ("127.0.0.1", "::1"):
            yield f"opens port {port.get('published')} to other machines"


def services(file, root):
    names = re.findall(r"\$\{(\w+)", file.read_text())
    env = {**os.environ, **{n: GIVEN.get(n, "/lab" if "HOME" in n or n in ("SOC", "KEYS") else "x") for n in names}, "ROOT": str(root), "HERE": str(root)}
    got = subprocess.run(["docker", "compose", "-f", str(file), "--profile", "*", "config", "--format", "json", "--no-path-resolution", "--no-env-resolution"], env=env, capture_output=True, text=True)
    return (json.loads(got.stdout)["services"], "") if got.returncode == 0 else (None, got.stderr.strip()[-300:])


def main(root):
    files = sorted([*root.glob("labs/*/compose.yaml"), *root.glob("services/*/compose.yaml"), *root.glob("soc/compose.yaml")])
    n = bad = 0
    with ThreadPoolExecutor(6) as pool:
        for file, (found, why) in zip(files, pool.map(lambda f: services(f, root), files)):
            if found is None:
                bad += 1
                print(f"{file.relative_to(root)}: Docker can't read it: {why}")
            for name, s in (found or {}).items():
                n += 1
                for fault in faults(file.parent.name, name, s):
                    bad += 1
                    print(f"{file.relative_to(root)}: {name} {fault}")
    print(f"{n} services, {bad} faults")
    sys.exit(bool(bad) or not n)


main(Path(sys.argv[1]).resolve() if sys.argv[1:] else HERE)
