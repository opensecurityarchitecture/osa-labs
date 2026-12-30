"""The scanner. It looks at each address that the network lets it reach, and one of them is on no list: what answers, which version runs, and whether the factory password opens it. It leaves the old press alone, since a scan can stop such a machine."""

import json
import os
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from common import No, keep_fresh, program_call

ESTATE = json.loads(Path("/estate.json").read_text())
NAMES = [n for n, about in ESTATE.items() if about["ring"]] + os.environ["ALSO"].split()
WHERE = {line.split()[1]: line.split()[0] for line in Path("/etc/hosts").read_text().splitlines() if len(line.split()) > 1 and ":" not in line.split()[0]}
TRY = {"user": "admin", "password": "factory"}


def plain(url, body=None):
    request = urllib.request.Request(url, method="POST" if body else "GET", data=json.dumps(body).encode() if body else None)
    try:
        with urllib.request.urlopen(request, timeout=4) as answer:
            return json.loads(answer.read())
    except urllib.error.HTTPError as error:
        raise No(error.code, "refused") from None


def look(name):
    address = f"{name}.osa.test:8443/"
    for ask in (lambda path, body=None: program_call(f"https://{address}{path}", "POST" if body else "GET", body), lambda path, body=None: plain(f"http://{address}{path}", body)):
        try:
            said = ask("version")
        except (No, OSError, ValueError):
            continue
        try:
            factory = "welcome" in ask("login", TRY)
        except No as no:
            factory = False if no.code in (401, 403, 404) else None
        except (OSError, ValueError):
            factory = None   # no answer, so nobody knows
        return {"name": name, "address": WHERE.get(f"{name}.osa.test"), "running": {said["program"]: said["version"]}, "factory password": factory}
    return None


if __name__ == "__main__":
    keep_fresh()
    print("scanner is ready", flush=True)
    while True:
        with ThreadPoolExecutor(4) as pool:
            found = [one for one in pool.map(look, NAMES) if one]
        try:
            program_call("https://findings.osa.test:8443/scan", "POST", found)
        except (No, OSError, ValueError) as error:
            print("later:", str(error)[:200], flush=True)
        time.sleep(float(os.environ.get("EVERY", "15")))
