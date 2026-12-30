"""A server of the clean room. It takes nothing on trust: each file has to be on a list that the rebuild pipeline signed, with the right sum. Then it starts the program."""

import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

LIST, SIGNATURE = Path("/server/manifest.json"), Path("/server/manifest.sig")


def whole():
    """The list, when it's signed and every file is as it says. A file that the list doesn't name stops the start too."""
    if not (LIST.exists() and SIGNATURE.exists()):
        return None
    text = LIST.read_bytes()
    if subprocess.run(["openssl", "dgst", "-sha384", "-verify", "/lab/rebuild.pub", "-signature", str(SIGNATURE)], input=text, capture_output=True).returncode:
        return print("refused: the pipeline didn't sign this list", flush=True)
    wanted = json.loads(text)
    there = {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for folder in ("/code", "/keys") for p in Path(folder).rglob("*") if p.is_file()}
    wrong = sorted(k for k in {*wanted["files"], *there} if wanted["files"].get(k) != there.get(k))
    if wrong:
        return print("refused: not as the list says:", ", ".join(wrong)[:300], flush=True)
    return wanted


print("empty, and waiting for its parts", flush=True)
while not (wanted := whole()):
    time.sleep(1)
print(f"starts {wanted['service']} from run {wanted['run']}", flush=True)
program = subprocess.Popen(wanted["start"], env={**os.environ, **wanted["environment"], "PYTHONPATH": "/code"})
now = SIGNATURE.read_bytes()
while program.poll() is None:
    time.sleep(1)
    if not SIGNATURE.exists() or SIGNATURE.read_bytes() != now:   # another run has begun, so this server starts from nothing again
        program.terminate()
sys.exit(program.wait())
