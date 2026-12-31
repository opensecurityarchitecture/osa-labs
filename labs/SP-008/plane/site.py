#!/usr/bin/env python3
"""The command of the people who run the shop's website. It signs in with your own certificate.

  site status                          which release runs, who approved it, and how many sessions are open (Mei)
  site block '^/search' "why"          turn a path away at the edge, within seconds (Mei)
  site rules | site open N             the rules at the edge, and taking one away again (Mei)
  site rotate                          replace every key: the sessions' secret, the database accounts, and the key service's own password (Mei)
  site threats                         the threat model: each threat, its routes and the decision on it (Noor, Ana, Ravi)
  site ideas                           changes to try. Most of them have a flaw in them on purpose (Ana, Ravi)
  site propose IDEA                    open a pull request with one of them (Ana, Ravi)
  site build [N]                       what the last build said, or the one of change N (Ana, Ravi, Noor)
  site events [word] | site alerts     what the shop reported, and what needs a look (Omar)
"""

import base64
import json
import re
import secrets
import sys
import time
from pathlib import Path

from common import API, KEYS, Caller, Refused

me, REPO = Caller("/me.pem", "/me-key.pem"), f"{API}repos/shop/shopfront"
RULES, IDEAS, EVENTS = Path("/rules"), Path("/ideas"), Path("/events")


def show(rows):
    print("\n".join(json.dumps(r) for r in rows) or "nothing")


def status():
    print(json.dumps(json.loads(me.send("https://shopfront.osa.test:8444/")), indent=2))


def rules():
    show({"rule": f.stem, "path": re.search(r'~ "(.*)"', f.read_text())[1], "why": f.read_text().splitlines()[0][2:]} for f in sorted(RULES.glob("*.conf")))


def block(path, why="blocked"):
    if not re.fullmatch(r"\^?/[A-Za-z0-9/_.*\[\]-]*\$?", path):
        sys.exit("give a path, such as ^/search")
    try:
        re.compile(path)   # a rule that the web server can't read would keep the later ones out too
    except re.error as wrong:
        sys.exit(f"{path} can't be read as a pattern: {wrong}")
    number = max([int(f.stem) for f in RULES.glob("*.conf")], default=0) + 1
    new = RULES / f"{number}.new"
    why = re.sub(r"[^\w .,:-]", "", why)
    new.write_text(f'# {why}\nif ($uri ~ "{path}") {{ set $rule "{number}"; return 403; }}\n')
    new.chmod(0o644)
    new.rename(RULES / f"{number}.conf")
    print(f"rule {number}: {path} ends at the edge")


def unblock(number):
    (RULES / f"{int(number)}.conf").unlink()
    print(f"rule {number} is gone")


def keys(path, body=None, token="", method="POST"):
    return json.loads(me.send(f"{KEYS}shopfront/{path}", method, json.dumps(body or {}).encode(), {"X-Vault-Token": token} if token else {}) or b"{}")


def rotate():
    token = keys("auth/cert/login", {"name": "site-admin"})["auth"]["client_token"]
    keys("secret/data/session", {"data": {"value": secrets.token_hex(32)}}, token)
    print("the secret behind the sessions is new: everybody has to sign in again")
    keys("database/rotate-root/shop", token=token)
    print("the key service's own password for the database is new, and nobody knows it")
    keys("sys/leases/revoke-prefix/database/creds/shopfront", token=token)
    print("every account the shop had in the database is gone. It fetches a new one by itself")


def threats():
    model = json.loads(me.text("shop/shopfront", "threat-model.json"))
    print(model["level"])
    show(model["threats"])


def ideas():
    show({"idea": f.stem, "title": json.loads(f.read_text())["title"]} for f in sorted(IDEAS.glob("*.json")))


def propose(name):
    idea, branch = json.loads((IDEAS / f"{Path(name).name}.json").read_text()), f"{Path(name).name}-{secrets.token_hex(3)}"
    files, name = [], idea["title"]
    for path, changes in idea["files"].items():
        old = me.ask(f"{REPO}/contents/{path}?ref=main")
        text = base64.b64decode(old["content"]).decode()
        for find, put in changes:
            if pin := re.fullmatch(r"([a-z0-9-]+)==([0-9.]+)", put):   # a component, with the checksum that our registry has
                put = f"{put} --hash=sha256:{me.ask(f'{API}packages/approved/pypi/{pin[1]}/{pin[2]}/files')[0]['sha256']}\n"
            if find and text.count(find) == 0 and text.count(put) == 1:   # the idea went in before, so this change takes it out again
                find, put, name = put, find, f"Take out: {idea['title']}"
            if find and text.count(find) != 1:
                sys.exit(f"{path} has changed since this idea was written")
            text = text.replace(find, put) if find else text + put
        files.append({"operation": "update", "path": path, "sha": old["sha"], "content": base64.b64encode(text.encode()).decode()})
    me.ask(f"{REPO}/contents", "POST", {"branch": "main", "new_branch": branch, "message": name, "files": files})
    print(f"change {me.ask(f'{REPO}/pulls', 'POST', {'title': name, 'head': branch, 'base': 'main'})['number']} is waiting for its build and a review: {name}")


def build(change=None):
    """Waits for the newest build, or for that of one change, and prints what it found."""
    head = me.ask(f"{REPO}/pulls/{change}")["head"]["sha"] if change else None
    for _ in range(120):
        run = next((r for r in me.ask(f"{REPO}/actions/runs?limit=20")["workflow_runs"] if head in (None, r["head_sha"])), None)
        if run and run["status"] == "completed":
            break
        time.sleep(1)
    else:
        sys.exit("no build ended in two minutes")
    said = "\n".join(me.send(f"{REPO}/actions/jobs/{j['id']}/logs").decode() for j in me.ask(f"{REPO}/actions/runs/{run['id']}/jobs")["jobs"])
    said = [re.sub(r"^\S+Z ", "", line) for line in said.splitlines()]
    told = [line for line in said if re.match(r"FOUND|FAIL:|ERROR:|AssertionError|Ran |OK$|handed in|\d+ routes", line)]
    print(f"{run['conclusion']}: {run['display_title']}\n" + "\n".join(told or said[-8:]))


def events(word=""):
    show([r for r in map(json.loads, (EVENTS / "events.jsonl").read_text().splitlines()) if word in json.dumps(r)][-25:])


def alerts():
    show(list(map(json.loads, (EVENTS / "alerts.jsonl").read_text().splitlines()))[-25:] if (EVENTS / "alerts.jsonl").exists() else [])


COMMANDS = {"status": status, "block": block, "rules": rules, "open": unblock, "rotate": rotate, "threats": threats, "ideas": ideas, "propose": propose, "build": build, "events": events, "alerts": alerts}
if __name__ == "__main__":
    if sys.argv[1:2] == [] or sys.argv[1] not in COMMANDS:
        sys.exit(__doc__.strip())
    try:
        COMMANDS[sys.argv[1]](*sys.argv[2:])
    except Refused as error:
        sys.exit(f"refused: {error.code} {re.sub(r'\s+', ' ', error.text)[:200]}")
    except FileNotFoundError as error:
        sys.exit(f"that isn't at this desk: {error.filename}")
    except OSError as error:
        sys.exit(f"no answer: {error}")
    except TypeError:
        sys.exit(__doc__.strip())
