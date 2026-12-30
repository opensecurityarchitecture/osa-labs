#!/usr/local/bin/python
"""
The command `office`, on the desk of everybody in this lab. It is a browser with your passkeys in it.

  office phone                          read the messages on your phone
  office enrol [CODE]                   make your passkey and your spare key, with the code from your phone
  office open APP [PAGE]                open leave, expenses, people or hr. It signs you in if you aren't yet
  office do APP ACTION [name=value ...] do something there, such as: office do expenses raise amount=40
  office ask ROLE "WHY" [DAYS]          ask for more access, for up to 90 days
  office requests                       the requests that you made, or that wait for you
  office approve last                   approve a request for a role you own. A number works too
  office review APP                     who may do what there, with the rights that nobody used at the top
  office remove WHO ROLE                take a right away. When you have been through the list: office reviewed APP
  office hire WHO "JOB" MANAGER [DATE]  human resources: add somebody to the HR records
  office move WHO "JOB"                 human resources: give somebody another job
  office end WHO                        human resources: end a contract today
  office reset WHO                      service desk: somebody lost their keys
  office confirm WHO                    their manager: yes, they told me so themselves
  office register [WHO]                 every identity there is, and where each one comes from. With a name: whether that account is closed everywhere
  office admin PATH                     identity administrators: read the settings of the sign-in service, such as: office admin /keys
  office trust NAME ADDRESS             identity administrators: accept a new partner. It raises an alert
  office distrust NAME                  identity administrators: take a partner away again
  office visit ADDRESS                  follow a link from a message
  office alerts                         security operations: what the watch found
  office alerts --wait "WORDS" [SECONDS] [SINCE]    wait for a new alert with those words, and fail without one
  office out                            sign out everywhere
"""

import hashlib
import html
import json
import os
import re
import secrets
import shutil
import sys
import time
import urllib.parse
from pathlib import Path

from device import Browser, Keys, Stopped, words
from keycloak import LOGIN, REALM, Refused, plainly, send

ADMIN = "https://login.osa.test:8444"
MINE = ("/me.pem", "/me-key.pem") if Path("/me.pem").exists() else None


def say(status, page):
    try:
        print(json.dumps(json.loads(page), indent=1) if len(page) > 300 else json.dumps(json.loads(page)))
    except ValueError:
        print(words(page)[:400])
    return 0 if status == 200 else 1


def page(app, path="/", /, **query):
    """Opens a page. Somebody who isn't signed in goes to the sign-in service and comes back."""
    browser = Browser(mine=MINE)
    try:
        if MINE and os.environ.get("FIRM"):
            query["with"] = "partner"
        status, _, text = browser.visit(f"https://{app}.osa.test:8443{path}" + ("?" + urllib.parse.urlencode(query) if query else ""))
        return status, text
    finally:
        browser.close()


def do(app, action, /, **body):
    status, text = page(app)
    if status not in (200, 403):   # 403 here only means that this person may not open the first page
        return say(status, text)
    browser = Browser(mine=MINE)
    status, _, text = browser.load(f"https://{app}.osa.test:8443/{action}", body)
    return say(status, text)


def enrol(code=None):
    """New passkeys are made in a folder of their own, and take the place of the old ones once they're registered. A code that is refused changes nothing."""
    who, device, used = os.environ["WHO"], Path("/device"), Path("/device/last-code")
    phone = Path("/phone/messages").read_text() if Path("/phone/messages").exists() else ""
    code = code or (re.findall(r"your code is (\w+)", phone) or [None])[-1]
    if not code:
        print("there is no code on your phone")
        return 1
    if used.exists() and used.read_text() == code:
        print("your passkey is on this device already, and your spare key works too")
        return 0
    new, old = device / "new", list(device.glob("*.json"))
    shutil.rmtree(new, ignore_errors=True)
    new.mkdir(mode=0o700)
    browser, made = Browser(keys=Keys(new)), False
    try:
        browser.cookies.clear()
        status, _, text = browser.visit("https://people.osa.test:8443/enrol", name=who, code=code)
        made = status == 200
        if made:
            status, _, text = browser.visit("https://people.osa.test:8443/spare", spare=True)
        if status == 200:
            used.write_text(code)
            print("your passkey is on this device, and your spare key works too. Put the spare somewhere safe")
            return 0
        return say(status, text)
    except Stopped:
        if made or not old:
            raise
        print("refused: that code is no longer good. The passkeys on this device are as they were")
        return 1
    finally:
        browser.close()
        if made:
            for file in old:
                file.unlink()
            for file in new.iterdir():
                file.replace(device / file.name)
        shutil.rmtree(new, ignore_errors=True)


def rights():
    """An administrator's own sign-in, with both keys. What comes back lasts five minutes."""
    verifier, done = secrets.token_urlsafe(48), "http://127.0.0.1/done"
    ask = {"client_id": "admin-tool", "response_type": "code", "scope": "openid", "redirect_uri": done, "state": secrets.token_hex(8), "code_challenge_method": "S256",
           "code_challenge": plainly(hashlib.sha256(verifier.encode()).digest()), "acr_values": "2"}
    browser = Browser(until=done)
    try:
        status, at, text = browser.visit(f"{LOGIN}/realms/{REALM}/protocol/openid-connect/auth?{urllib.parse.urlencode(ask)}")
    finally:
        browser.close()
    code = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(at).query)).get("code") if status == 0 else None
    if not code:
        raise Stopped(words(text)[:300] or at)
    form = {"grant_type": "authorization_code", "client_id": "admin-tool", "code": code, "redirect_uri": done, "code_verifier": verifier}
    return json.loads(send(f"{LOGIN}/realms/{REALM}/protocol/openid-connect/token", "POST", urllib.parse.urlencode(form).encode())[0])["access_token"]


def admin(path, method="GET", body=None):
    head = {"Authorization": "Bearer " + rights(), "Content-Type": "application/json"}
    got = send(f"{ADMIN}/admin/realms/{REALM}{path}", method, json.dumps(body).encode() if body is not None else None, head)[0]
    print(json.dumps(json.loads(got), indent=1) if got else "done")
    return 0


def trust(name, at):
    return admin("/identity-provider/instances", "POST", {"alias": name, "providerId": "oidc", "enabled": True, "hideOnLogin": True, "config": {
        "issuer": at, "authorizationUrl": at + "/authorize", "tokenUrl": at + "/token", "clientId": "osa-labs", "clientAuthMethod": "private_key_jwt", "validateSignature": "true", "useJwksUrl": "true", "jwksUrl": at + "/keys"}})


def follow(address):
    browser = Browser()
    try:
        status, _, text = browser.visit(address)
    finally:
        browser.close()
    return say(status, text)


def alerts(option=None, words="", seconds="120", since=""):
    file = Path("/evidence/alerts.jsonl")
    if option != "--wait":
        print(file.read_text().strip() if file.exists() else "no alerts")
        return 0
    since, until = since or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), time.time() + int(seconds)
    while time.time() < until:
        for line in file.read_text().splitlines() if file.exists() else ():
            if json.loads(line)["time"] >= since and words.lower() in line.lower():
                print(line)
                return 0
        time.sleep(1)
    print(f"no alert with those words in {seconds} seconds")
    return 1


def out():
    browser = Browser()
    ended = browser.load(f"{LOGIN}/realms/{REALM}/protocol/openid-connect/logout")
    if "logoutConfirm" in ended[2] or "session_code" in ended[2]:
        form = re.search(r'<form[^>]*action="([^"]+)"', ended[2])
        code = re.search(r'name="session_code" value="([^"]*)"', ended[2])
        browser.load(urllib.parse.urljoin(ended[1], html.unescape(form[1])), {"session_code": code[1] if code else "", "confirmLogout": "Logout"})
    browser.cookies.clear()
    browser.close()
    print("signed out")
    return 0


def main(what="help", *rest):
    pairs = dict(x.split("=", 1) for x in rest if "=" in x)
    plain = [x for x in rest if "=" not in x]
    if what == "phone":
        print(Path("/phone/messages").read_text().strip() if Path("/phone/messages").exists() else "no messages")
        return 0
    calls = {
        "enrol": lambda: enrol(*rest), "open": lambda: say(*page(plain[0], *plain[1:], **pairs)), "do": lambda: do(plain[0], plain[1], **pairs),
        "ask": lambda: do("people", "ask", role=rest[0], why=rest[1], days=rest[2] if len(rest) > 2 else "30"), "requests": lambda: say(*page("people", "/requests")),
        "approve": lambda: do("people", "approve", id=rest[0]), "review": lambda: say(*page("people", "/review", app=rest[0])), "remove": lambda: do("people", "remove", who=rest[0], role=rest[1]),
        "reviewed": lambda: do("people", "reviewed", app=rest[0]), "register": lambda: say(*page("people", "/register", **({"who": rest[0]} if rest else {}))),
        "hire": lambda: do("hr", "hire", who=plain[0], job=plain[1], manager=plain[2], start=plain[3] if len(plain) > 3 else "", **{"seen": "a passport", **pairs}),
        "move": lambda: do("hr", "move", who=rest[0], job=rest[1]), "end": lambda: do("hr", "end", who=rest[0]),
        "reset": lambda: do("people", "reset", who=plain[0], **pairs), "confirm": lambda: do("people", "confirm", who=rest[0]),
        "admin": lambda: admin(*rest), "trust": lambda: trust(*rest), "distrust": lambda: admin(f"/identity-provider/instances/{rest[0]}", "DELETE"), "out": out,
        "visit": lambda: follow(rest[0]), "alerts": lambda: alerts(*rest)}
    if what not in calls:
        print(__doc__.strip())
        return 0 if what in ("help", "--help", "-h") else 2
    try:
        return calls[what]()
    except (Stopped, Refused) as no:
        print("refused:", no)
    except OSError as error:
        print("refused: the network has no way from this desk to that service" if "timed out" in str(error) or "unreachable" in str(error) else f"refused: {error}")
    except IndexError:
        print("something is missing. See: office help")
    return 1


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
