"""
The agent on one system. Every few seconds it asks the patch service which version it should have, installs it with Alpine's own tool, starts the program again, and
reports what is installed and what really runs. Before a fix for a flaw under attack it copies the disk. It never opens a port, and it takes a package only with the maker's signature.
"""

import hashlib
import os
import re
import subprocess
import sys
import tarfile
import time
from pathlib import Path

from common import No, keep_fresh, program_call

NAME, ROOT, STATE = os.environ["NAME"], Path("/state/root"), Path("/state")
PATCH, FINDINGS, SELF = "https://patch.osa.test:8443/", "https://findings.osa.test:8443/", f"https://{os.environ['NAME']}.osa.test:8443/"
HELD = STATE / "no-restart"   # a system whose owner holds the restart back
child = None


def installed():
    said = subprocess.run(["apk", "list", "--root", str(ROOT), "--installed"], capture_output=True, text=True).stdout
    found = re.search(r"^lab-greeting-(\S+)-r\d+ ", said, re.M)
    return found[1] if found else None


def sums():
    return {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted((ROOT / "usr").rglob("*")) if p.is_file()} if ROOT.exists() else {}


def copy_disk():
    name = f"{NAME}-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}.tar"
    with tarfile.open(f"/copies/{name}", "w") as tar:
        tar.add(ROOT, "root")
        if (STATE / "requests.jsonl").exists():
            tar.add(STATE / "requests.jsonl", "requests.jsonl")
    return name


def install(version, sha256):
    data = program_call(f"{PATCH}package?version={version}", raw=True)
    if hashlib.sha256(data).hexdigest() != sha256:
        raise No(422, "the package isn't the one that the patch service named")
    file = Path(f"/tmp/{version}.apk")
    file.write_bytes(data)
    first = [] if ROOT.exists() else ["--initdb"]
    ROOT.mkdir(exist_ok=True)
    out = subprocess.run(["apk", "add", "-q", "--usermode", *first, "--force-non-repository", "--root", str(ROOT), "--keys-dir", "/lab/maker", "--no-network", "--no-cache", "--repositories-file", "/dev/null", str(file)], capture_output=True, text=True)
    if out.returncode:
        raise No(422, (out.stdout + out.stderr).strip()[-200:])


def start():
    global child
    if child:
        child.terminate()
        child.wait()
    child = subprocess.Popen([sys.executable, "-Bu", "/service.py"])


def look():
    """What the running program says about itself, asked the way any caller would."""
    try:
        return program_call(SELF + "version")["version"], program_call(SELF + "health")["well"]
    except (No, OSError, ValueError):
        return None, False


def main():
    ours, copied = {}, None
    while True:
        try:
            if want := program_call(PATCH + "wanted"):
                if want["version"] != installed():
                    if want["copy"] and ROOT.exists():
                        copied = copy_disk()
                    strange_before = {p: h for p, h in sums().items() if ours and ours.get(p) != h}
                    install(want["version"], want["sha256"])
                    ours = {p: h for p, h in sums().items() if p not in strange_before or p.endswith("greeting.py")}
                    if not HELD.exists():
                        start()
                elif not child or child.poll() is not None or (not HELD.exists() and (STATE / "restart").exists()):
                    (STATE / "restart").unlink(missing_ok=True)
                    ours = ours or {p: h for p, h in sums().items() if p.endswith("greeting.py")}
                    start()
                for _ in range(20):   # the program needs a moment
                    running, well = look()
                    if running:
                        break
                    time.sleep(0.25)
                have = installed()
                strange = [p for p, h in sums().items() if ours.get(p) != h]
                program_call(FINDINGS + "report", "POST", {"installed": {"lab-greeting": have}, "running": {"lab-greeting": running}, "strange": strange, "copy": copied})
                program_call(PATCH + "report", "POST", {"installed": have, "running": running, "well": well})
        except (No, OSError, ValueError) as error:
            print("later:", str(error)[:200], flush=True)
        time.sleep(4)


if __name__ == "__main__":
    keep_fresh()
    print(NAME, "is ready", flush=True)
    main()
