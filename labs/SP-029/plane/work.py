#!/usr/local/bin/python -B
"""
The command `work`: what each person does with their applications, from the computer in front of them.

  everybody           work report [--unwatched | --unpatched]    send a report on this computer's health, signed by the computer
                      work open APP[/PAGE]                       open a page of an application: plans, news, trial, repairs
                      work change APP[/PAGE] "TEXT"              write to it
                      work download APP[/PAGE]/drawing [SECONDS] a large file, on a slow line
                      work direct                                look for a way around the gateway
                      work session                               which session this browser has, and until when
  Noor, Ines, Mei     work policy | ideas | propose IDEA "WHY" | checks N | approve N | withdraw N    (N can be: last)
  Omar                work decisions [N] | alerts [N] | sessions | risk WHO low|medium|high | lost WHO | found WHO | close WHO|all | longer MINUTES "WHY"
                      work alerts --wait "WORDS" [SECONDS] [SINCE]     wait for a new alert with those words, and fail without one
  Mei                 work emergency ACCOUNT APP                 when the decision point and the sign-in service are both away
  Kit                 work stolen APP                            Ana's cookies are here, on another computer
"""

import base64
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

from device import Browser, Stopped, words
from keycloak import Refused, plainly, signed
from sso import mine, show

HOME, PAIR = "https://access-gateway.osa.test:8443", ("/managed/device.pem", "/managed/device-key.pem")
REPO, HEALTH, GATE = "https://code.osa.test:8443/api/v1/repos/access/policy", "https://device-health.osa.test:8443", "https://access-gateway.osa.test:8444"
STORE = Path("/evidence/store")


def managed():
    return PAIR if Path(PAIR[0]).exists() else None


def browser():
    return Browser(managed=managed(), shown=("access-gateway.osa.test",))


def post(path, body, also=None):
    """A call to the gateway with this computer's certificate."""
    b = browser()
    try:
        with b.known.open(urllib.request.Request(HOME + path, method="POST", data=json.dumps(body).encode(), headers={"Content-Type": "application/json", **(also or {})}), timeout=30) as got:
            return got.status, got.read().decode()
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode(errors="replace")
    finally:
        b.close()


def say(status, text):
    print(status, (text if text.lstrip().startswith(("{", "[")) else words(text))[:2500])
    return 0 if status == 200 else 1


def report(*how):
    said = {"device": f"{os.environ['WHO']}.devices.osa.test", "at": int(time.time()), "patched": "--unpatched" not in how, "encrypted": True, "watched": "--unwatched" not in how}
    if not managed():
        raise Stopped("this computer has no certificate, so nobody would believe its report")
    return say(*post("/device-report", {"report": signed(said, PAIR[1], {"typ": "report+jwt", "kid": "1"})}))


def visit(page):
    """Opens a page as a browser does, sign-in included."""
    b = browser()
    try:
        status, _, text = b.visit(f"{HOME}/{page}")
        if b.asks:
            print("(your passkey was asked for)", file=sys.stderr, flush=True)
        return status, text
    except ssl.SSLError as error:
        return 0, f"no connection: {error.reason}"
    finally:
        b.close()


def change(page, text):
    visit(page.split("/")[0] + "/who")
    return say(*post("/" + page, {"note": text, "text": text}))


def download(page, seconds="60"):
    status, text = visit(page.split("/")[0] + "/who")
    if status != 200:
        return say(status, text)
    b, begun, got = browser(), time.time(), 0
    try:
        with b.known.open(f"{HOME}/{page}", timeout=40) as answer:
            while time.time() - begun < float(seconds):
                piece = answer.read1(65536)
                if not piece:
                    print(f"the download ended after {time.time() - begun:.0f} s and {got // 1024} KB. The file has 4800 KB")
                    return 1
                got += len(piece)
    except urllib.error.HTTPError as error:
        return say(error.code, error.read().decode(errors="replace"))
    except (OSError, ssl.SSLError) as error:
        print(f"the download broke off after {time.time() - begun:.0f} s and {got // 1024} KB: {type(error).__name__}")
        return 1
    print(f"still going after {seconds} s: {got // 1024} KB")
    return 0


def direct():
    """The same places without the gateway."""
    for name, port in (("plans", 8080), ("plans", 8443), ("office-apps", 8080), ("plans-data", 8443), ("decision-point", 8443), ("decision-log", 8443)):
        try:
            socket.create_connection((f"{name}.osa.test", port), 3).close()
            print(f"{name}:{port} is open")
        except OSError as error:
            print(f"{name}:{port} {'no answer' if isinstance(error, TimeoutError) else error.strerror}")
    return 0


def session():
    from http.cookiejar import LWPCookieJar
    jar = LWPCookieJar("/device/cookies")
    jar.load(ignore_discard=True)
    print("a session at the gateway:", any(c.name == "__Host-session" and c.domain.startswith("access-gateway.") for c in jar))
    return 0


def held(name, ref="main"):
    got = mine(f"{REPO}/contents/{name}?ref={ref}")
    return got["sha"], base64.b64decode(got["content"]).decode()


def policy():
    said = json.loads(held("policy.json")[1])
    for app, rule in said["applications"].items():
        level = said["levels"][rule["level"]]
        print(f"{app:8} {rule['level']:10} owner {rule['owner']:5} read: {', '.join(rule['read']):18} change: {', '.join(rule['change']) or 'nobody':6} a grant: {rule.get('seconds', level['seconds'])} s")
    return 0


def ideas():
    for file in sorted(Path("/ideas").glob("*.json")):
        print(f"{file.stem:24} {json.loads(file.read_text())['title']}")
    return 0


def propose(name, why):
    if not re.fullmatch(r"[a-z-]{3,40}", name) or not Path(f"/ideas/{name}.json").exists():
        raise Stopped("there is no such idea. See: work ideas")
    idea, branch = json.loads(Path(f"/ideas/{name}.json").read_text()), f"{name}-{int(time.time())}"
    mine(f"{REPO}/branches", "POST", {"new_branch_name": branch, "old_branch_name": "main"})
    for file, changes in idea["files"].items():
        sha, text = held(file, branch)
        for old, new in changes:
            if text.count(old) != 1:
                raise Stopped(f"{file} has changed since this idea was written")
            text = text.replace(old, new)
        mine(f"{REPO}/contents/{file}", "PUT", {"branch": branch, "message": idea["title"], "sha": sha, "content": base64.b64encode(text.encode()).decode()})
    pull = mine(f"{REPO}/pulls", "POST", {"base": "main", "head": branch, "title": idea["title"], "body": why})
    return show({"proposed": pull["number"], "title": idea["title"], "next": f"the build takes about half a minute: work checks {pull['number']}"})


def checked(number):
    """What the build and the decision point say about a change. It waits for both."""
    if number == "last":
        number = mine(f"{REPO}/pulls?state=open&sort=newest")[0]["number"]
    pull = mine(f"{REPO}/pulls/{number}")
    for _ in range(180):
        said = {s["context"]: s for s in reversed(mine(f"{REPO}/commits/{pull['head']['sha']}/status").get("statuses") or [])}
        if len(said) >= 2 and all(s["status"] != "pending" for s in said.values()):
            break
        time.sleep(1)
    return pull, said


def checks(number):
    pull, said = checked(number)
    show({"change": pull["number"], "title": pull["title"], "by": pull["user"]["login"], **{c: f"{s['status']}: {s['description']}" for c, s in said.items()}})
    return 0


def approve(number):
    pull, said = checked(number)
    if len(said) < 2 or any(s["status"] != "success" for s in said.values()):
        print("refused:", "; ".join(f"{c}: {s['description']}" for c, s in said.items() if s["status"] != "success") or "not everything has looked at this change yet")
        return 1
    mine(f"{REPO}/pulls/{pull['number']}/reviews", "POST", {"event": "APPROVED", "body": "Checked"})
    for left in range(90, 0, -1):
        try:
            mine(f"{REPO}/pulls/{pull['number']}/merge", "POST", {"Do": "squash"})
            return show({"approved": pull["number"], "title": pull["title"], "asked by": pull["user"]["login"], "live": "in a few seconds"})
        except Refused as error:   # the code server may still compare the change with main, or build it a second time: once for the commit and once for the request
            if error.code not in (405, 409) or not re.search("try again|status check", error.text.lower()) or left == 1:
                raise
            time.sleep(1)
            if failed := [f"{c}: {s['description']}" for c, s in checked(pull["number"])[1].items() if s["status"] in ("failure", "error")]:
                print("refused:", "; ".join(failed))
                return 1


def withdraw(number):
    if number == "last":
        number = mine(f"{REPO}/pulls?state=open&sort=newest")[0]["number"]
    return show({"withdrawn": mine(f"{REPO}/pulls/{number}", "PATCH", {"state": "closed"})["number"]})


def tail(file, many=12):
    path = STORE / file
    for line in path.read_text().splitlines()[-int(many):] if path.exists() else ["nothing yet"]:
        if line.startswith("{"):
            line = json.dumps({k: v for k, v in json.loads(line).items() if k not in ("before", "came", "case") and v is not None})
        print(line)
    return 0


def alerts(many=12, words="", seconds="60", since=""):
    if many != "--wait":
        return tail("alerts.jsonl", many)
    since, until, path = since or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), time.time() + int(seconds), STORE / "alerts.jsonl"
    while time.time() < until:
        for line in path.read_text().splitlines() if path.exists() else ():
            if json.loads(line)["time"] >= since and words.lower() in line.lower():
                print(line)
                return 0
        time.sleep(1)
    print(f"no alert with those words in {seconds} seconds")
    return 1


def emergency(account, app):
    """The account's key signs the gateway's question. In the lab the key is a file. A real one is a hardware key from the safe."""
    key = f"/emergency/{account}.pem"
    if not Path(key).exists():
        raise Stopped("the key of that account isn't here")
    status, text = post("/emergency/ask", {})
    if status != 200:
        return say(status, text)
    ask = json.loads(text)["sign"]
    serial = subprocess.run(["openssl", "x509", "-in", PAIR[0], "-noout", "-serial"], capture_output=True, text=True, check=True).stdout.strip().removeprefix("serial=")
    seal = subprocess.run(["openssl", "dgst", "-sha384", "-sign", key], input=f"{ask} {account} {app} {serial}".encode(), capture_output=True, check=True).stdout
    status, text = post("/emergency", {"account": account, "app": app, "signed": ask, "seal": plainly(seal)})
    say(status, text)
    return say(*visit(f"{app}/")) if status == 200 else 1


def stolen(app):
    """Another computer, with the cookies from Ana's. It has no certificate of ours."""
    jar = Path("/stolen/cookies")
    if not jar.exists():
        raise Stopped("there is nothing to steal until Ana has opened an application: ./lab as ana work open news")
    from http.cookiejar import LWPCookieJar
    cookies = LWPCookieJar(str(jar))
    cookies.load(ignore_discard=True)
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile="/lab/trust.pem")), urllib.request.HTTPCookieProcessor(cookies))
    try:
        with opener.open(f"{HOME}/{app}/", timeout=20) as got:
            return say(got.status, got.read().decode())
    except urllib.error.HTTPError as error:
        return say(error.code, error.read().decode(errors="replace"))


def main(what="help", *rest):
    named = {"report": report, "open": lambda page: say(*visit(page)), "change": change, "download": download, "direct": direct, "session": session, "policy": policy, "ideas": ideas, "propose": propose,
             "checks": checks, "approve": approve, "withdraw": withdraw,
             "decisions": lambda n=12: tail("records.jsonl", n), "alerts": alerts, "sessions": lambda: show(mine(f"{GATE}/sessions")), "devices": lambda: show(mine(f"{HEALTH}/devices")),
             "risk": lambda who, risk: show(mine(f"{HEALTH}/mark", "POST", {"who": who, "risk": risk})), "lost": lambda who: show(mine(f"{HEALTH}/mark", "POST", {"who": who, "lost": True})),
             "found": lambda who: show(mine(f"{HEALTH}/mark", "POST", {"who": who, "lost": False})),
             "close": lambda who: show(mine(f"{GATE}/end", "POST", {"all": True} if who == "all" else {"who": who})), "longer": lambda n, why: show(mine(f"{GATE}/longer", "POST", {"minutes": int(n), "why": why})),
             "emergency": emergency, "stolen": stolen}
    if what not in named:
        print(__doc__.strip())
        return 0 if what == "help" else 2
    try:
        return named[what](*rest) or 0
    except Refused as error:
        print(f"refused: {error.code} {error.text[:300]}")
    except Stopped as error:
        print(f"refused: {error}")
    except TypeError:
        print(__doc__.strip())
        return 2
    except (urllib.error.URLError, OSError) as error:
        reason = getattr(error, "reason", error)
        print("refused: the network has no way from this desk to that service" if "timed out" in str(reason) else f"refused: {reason}")
    return 1


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
