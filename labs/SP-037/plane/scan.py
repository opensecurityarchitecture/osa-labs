"""The daily scan, which runs every 20 seconds here. It lists the administrators of each system, and takes off whoever isn't on the request service's list."""

import json
import subprocess
import tempfile
import time
from pathlib import Path

from calls import ACCESS, ask, new_key
from common import keep_fresh

SYSTEMS = json.loads(Path("/policy.json").read_text())["systems"]


def on(system, *command):
    with tempfile.TemporaryDirectory(dir="/run/sessions") as folder:
        got = ask(ACCESS + "scan", {"system": system, "public_key": new_key(folder)})
        Path(folder, "key-cert.pub").write_text(got["certificate"] + "\n")
        out = subprocess.run(["ssh", "-q", "-i", f"{folder}/key", "-o", "IdentitiesOnly=yes", "-o", "UserKnownHostsFile=/keys/broker/known_hosts", "-o", "StrictHostKeyChecking=yes",
                              "-o", "ConnectTimeout=5", f"root@{got['host']}", *command], capture_output=True, text=True, timeout=20)
        if out.returncode:
            raise OSError(f"{system}: the scan didn't get in {out.stderr.strip()[-120:]}")
        return out.stdout.split()


if __name__ == "__main__":
    keep_fresh()
    print("the scan runs every 20 seconds", flush=True)
    while True:
        for system in SYSTEMS:
            try:
                for account in ask(ACCESS + "found", {"system": system, "admins": on(system, "list")})["remove"]:
                    on(system, "remove", account)
            except Exception as error:  # one system that fails doesn't stop the scan of the others
                print(system, type(error).__name__, error, flush=True)
        time.sleep(20)
