"""The forensic workspace. It fetches a copy of an item, checks its hash each time, and shows what the copy says. No way leads from here to the company or to the outside.

The Sleuth Kit reads the disk image, as it would read one from a real server."""

import hashlib
import json
import os
import re
import subprocess
import threading
from pathlib import Path

from common import No, program_call, serve, stamp, still_connected
from bucket import Archive

store, WORK = Archive("analyst", Path("/keys/store.key").read_text().strip()), Path("/work")


def original(item):
    code, data, _ = store.call("GET", f"/evidence/{item['name']}")
    if code != 200:
        raise No(502, f"the evidence store said {code}")
    return data


def copy(case, name):
    """A copy that nobody may write to, with a hash that is the same as at the moment of collection."""
    item = next((i for i in reversed(case["items"]) if i["name"] == name or name in ("disk", "memory") and i["kind"] == name), None) or No(404, "that case has no such item")
    if isinstance(item, No):
        raise item
    file = WORK / item["name"].replace("/", "_")
    if not file.exists():
        file.write_bytes(original(item))
        file.chmod(0o400)
    if (now := hashlib.sha256(file.read_bytes()).hexdigest()) != item["sha256"]:
        raise No(409, f"this copy isn't what was collected: {now[:12]} in place of {item['sha256'][:12]}")
    return file, item


def kit(*words):
    got = subprocess.run(words, capture_output=True)
    if got.returncode:
        raise No(500, got.stderr.decode(errors="replace").strip()[:200])
    return got.stdout.decode(errors="replace")


def answer(call):
    body = call.body
    case = program_call(f"https://incident-cases.osa.test:8443/cases/{body['case']}", headers={"Authorization": call.token or ""})   # the case system decides who sees the case
    file, item = copy(case, body["item"])
    base = {"case": case["n"], "item": item["name"], "sha256": item["sha256"], "hash still matches": True}
    if call.path == "/timeline":
        rows = [line.split("|") for line in kit("fls", "-r", "-p", "-m", "/", "-i", "raw", "-f", "ext4", str(file)).splitlines()]
        files = sorted((int(r[8]), r[1]) for r in rows if len(r) == 11 and r[3].startswith("r/r"))
        return {**base, "written to, in UTC": [f"{stamp(at)}  {name}" for at, name in files]}
    if call.path == "/read":
        if item["kind"] == "memory":
            return {**base, "memory": json.loads(file.read_text())}
        found = re.search(rf"^r/r (\d+):\t{re.escape(body['path'].strip('/'))}$", kit("fls", "-r", "-p", "-i", "raw", "-f", "ext4", str(file)), re.M) or No(404, "the image has no such file")
        if isinstance(found, No):
            raise found
        return {**base, "path": body["path"], "text": kit("icat", "-i", "raw", "-f", "ext4", str(file), found[1])[-4000:]}
    if call.path == "/alter":   # an analyst who forgets that this is evidence
        try:
            with open(file, "r+b") as out:
                out.write(b"x")
        except PermissionError:
            after = {what: hashlib.sha256(data).hexdigest() for what, data in (("the copy", file.read_bytes()), ("the original", original(item)))}
            return {**base, "written": False, "why": "the copy is read-only, and the original is locked in the store", "hash afterwards": after, "hash still matches": set(after.values()) == {item["sha256"]}}
        raise No(500, "the copy could be changed")
    raise No(404, "there is nothing here")


for old in WORK.iterdir():
    os.chmod(old, 0o600), old.unlink()
threading.Thread(target=still_connected, daemon=True).start()
print("workspace is ready", flush=True)
serve(answer, callers="/lab/response.pem")
