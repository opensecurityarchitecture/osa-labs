#!/usr/bin/env python3
"""The command at a desk of the monitoring team. It signs in with that person's own certificate from the monitoring platform.

  soc alerts                       the last thirty alerts
  soc alerts --wait "WORDS" [SECONDS] [SINCE]   wait for a new alert with those words, and fail without one
  soc alert 12                     one alert, with the owner, the rights, the open flaws and what was done
  soc decide 12 planned work       writes down a decision, with your name and the time
  soc cases                        what incident response has
  soc sources                      each source, how much it sent, and when last
  soc allowed                      what a machine may do alone, and who signed it
  soc state|end-sessions|isolate|release laptop-2    an order to the isolation controls
  soc isolated                     who is cut off now
  soc hunt "Accepted" --not " from [0-9]+.[0-9]+.50."    a search in the archive, with a regular expression. --in copy takes the test copy
  soc change billing 30 accounts new administrator   says that you'll work on the accounts of a machine for 30 minutes. The other kind of work is logging
  soc rule list | propose NAME | review N | approve N | merge N | edit NAME
"""

import json
import os
import re
import sys
import time
from base64 import b64encode
from pathlib import Path

from common import No, program_call
from bucket import Archive

ME, COMPANY = ("/me.pem", "/me-key.pem"), ("/company.pem", "/company-key.pem")
CONSOLE, ISOLATION, CASES = (f"https://{name}.osa.test:8443" for name in ("console", "isolation", "cases"))
REPO = "https://code.osa.test:8443/api/v1/repos/security/detections"


def ask(url, method="GET", body=None, pair=None):
    return program_call(url, method, body, pair=pair or ME)


def wait_for(read, words, seconds="120", since=""):
    """The first alert with those words from that time on, or else from now on."""
    since, until = since or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), time.time() + int(seconds)
    while time.time() < until:
        for found in read():
            if found.get("queued", found["time"]) >= since and words.lower() in json.dumps(found, ensure_ascii=False).lower():
                return found
        time.sleep(1)
    sys.exit(f"no alert with those words in {seconds} seconds")


def hunt(words):
    bucket, without, question = "logs", None, words[0]
    for option, value in zip(words[1::2], words[2::2]):
        bucket, without = (value, without) if option == "--in" else (bucket, value) if option == "--not" else sys.exit(__doc__)
    archive, found, read = Archive("hunter", Path("/hunter.key").read_text().strip()), 0, 0
    damaged = []
    try:
        names = archive.names(bucket)
    except OSError as error:
        sys.exit(str(error))
    for name in names:
        for line in archive.call("GET", f"/{bucket}/{name}")[1].decode().splitlines():
            try:
                record, read = json.loads(line), read + 1
            except ValueError:   # somebody changed the file. The search goes on, and says so at the end
                damaged.append(name)
                continue
            text = f"{record.get('host')} {record.get('program')}: {record.get('message')}"
            if re.search(question, text) and not (without and re.search(without, text)):
                found += 1
                print(record.get("time"), text)
    print(f"{found} of {read} records")
    for name in sorted(set(damaged)):
        print(f"{damaged.count(name)} damaged in {name}")


def rule(words):
    what, which = words[0], (words[1:] or [""])[0]
    if what == "list":
        return [f["name"] for f in ask(f"{REPO}/contents", pair=COMPANY) if f["type"] == "dir"]
    if what == "propose":
        folder, name = Path("/ideas") / which, f"{which}-{os.urandom(3).hex()}"
        old = ask(f"{REPO}/contents/register.json", pair=COMPANY)
        import base64
        register = json.loads(base64.b64decode(old["content"])) | {which: json.loads((folder / "register.json").read_text())}
        files = [{"operation": "update", "path": "register.json", "sha": old["sha"], "content": b64encode((json.dumps(register, indent=2) + "\n").encode()).decode()}]
        there = {f["path"]: f["sha"] for f in (ask(f"{REPO}/contents/{which}", pair=COMPANY) if which in rule(["list"]) else [])}
        for f in sorted(folder.iterdir()):
            if f.name != "register.json":
                path = f"{which}/{f.name}"
                files.append({"operation": "update" if path in there else "create", "path": path, **({"sha": there[path]} if path in there else {}), "content": b64encode(f.read_bytes().replace(b"10.77.", os.environ.get("LAB_NET", "10.77").encode() + b".")).decode()})
        ask(f"{REPO}/contents", "POST", {"branch": "main", "new_branch": name, "message": f"Rule: {which}", "files": files}, COMPANY)
        return {"pull request": ask(f"{REPO}/pulls", "POST", {"base": "main", "head": name, "title": f"Rule: {which}"}, COMPANY)["number"]}
    if what == "review":
        pull = ask(f"{REPO}/pulls/{which}", pair=COMPANY)
        said = ask(f"{REPO}/commits/{pull['head']['sha']}/status", pair=COMPANY)
        return {"title": pull["title"], "by": pull["user"]["login"], "pipeline": [f"{s['status']}: {s['description']}" for s in said.get("statuses") or []]}
    if what == "approve":
        return {"state": ask(f"{REPO}/pulls/{which}/reviews", "POST", {"event": "APPROVED", "body": "Read, and tried on the recorded attack"}, COMPANY)["state"]}
    if what == "merge":
        ask(f"{REPO}/pulls/{which}/merge", "POST", {"Do": "squash"}, COMPANY)
        return {"merged": which}
    if what == "edit":
        return ask(f"{CONSOLE}/rules/{which}", "PUT", {"enabled": False})
    sys.exit(__doc__)


def main(what="", *words):
    if what == "alerts" and words[:1] == ("--wait",) and len(words) > 1:
        return wait_for(lambda: [ask(f"{CONSOLE}/alerts/{a['id']}") for a in ask(f"{CONSOLE}/alerts")[-8:]], *words[1:])
    if what == "alerts":
        for a in ask(f"{CONSOLE}/alerts"):
            print(f"{a['id']:>4}  {a['time'][:19]}  {a['level']:<13} {a['machine']:<10} {a['title']}  [{(a['decision'] or {}).get('text', 'waits for a decision')}]{'  ' + a['case'] if a['case'] else ''}")
        return None
    if what in ("state", "end-sessions", "isolate", "release", "run") and words:
        return ask(f"{ISOLATION}/{what}", "POST", {"machine": words[0], "why": " ".join(words[1:]) or "asked for by an analyst"})
    simple = {"cases": f"{CASES}/cases", "changes": f"{CASES}/changes", "allowed": f"{ISOLATION}/allowed", "isolated": f"{ISOLATION}/isolated"}
    if what in simple:
        return ask(simple[what])
    if what == "sources":
        return json.loads(Path("/evidence/sources.json").read_text()) if Path("/evidence/sources.json").exists() else {}
    if what == "alert" and words:
        return ask(f"{CONSOLE}/alerts/{words[0]}")
    if what == "decide" and len(words) > 1:
        return ask(f"{CONSOLE}/alerts/{words[0]}/decision", "POST", {"text": " ".join(words[1:])})
    if what == "change" and len(words) > 3:
        return ask(f"{CASES}/changes", "POST", {"machine": words[0], "minutes": words[1], "kind": words[2], "what": " ".join(words[3:])}, COMPANY)
    if what == "hunt" and words:
        return hunt(words)
    if what == "rule" and words:
        return rule(words)
    sys.exit(__doc__)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--company"]:   # with the account of the company, which the platform refuses
        ME = COMPANY
        del sys.argv[1]
    try:
        said = main(*sys.argv[1:])
        if said is not None:
            print(json.dumps(said, indent=1))
    except No as no:
        sys.exit(f"refused ({no.code}): {no.why}")
