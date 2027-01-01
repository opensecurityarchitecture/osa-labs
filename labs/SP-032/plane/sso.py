#!/usr/local/bin/python
"""
The command `sso`: your browser on a device that the company manages, and the settings of the sign-in service. Make your passkey first, with: office enrol

  sso open APP [PAGE]                   open portal or payroll, such as: sso open portal /records
  sso session                           what your browser holds after that: the names of the cookies and who may read them
  sso ask APP SCOPE "WHY"               ask for an application that isn't on the list, such as: sso ask mail-helper mail.read "It sorts my mail"
  sso requests                          identity administrators: what people asked for
  sso apps                              the approved applications, and what each may ask for
  sso propose APP add|remove SCOPE "WHY"  propose a change. It goes live after somebody else's approval
  sso trust NAME ISSUER DOMAIN "WHY"    propose a partner whose people may sign in here. Its public key comes in on the input
  sso register "WHY"                    propose new applications and their scopes, as JSON on the input
  sso approve last                      identity administrators: approve somebody else's change. A number works too
  sso withdraw NUMBER                   take back a change of your own
  sso revoke WHO [off]                  security operations: end somebody's sessions and tokens, and with `off` close the account
  sso allow WHO                         security operations: open the account again
  sso alerts                            security operations: new rights, changes around the approval, and emergency accounts
  sso emergency 1                       sign in with an emergency account from the safe (SAFE=1 ./lab as idris sso emergency 1). It raises an alert

With OWN=1 in front of ./lab you sit at a computer of your own, with the same passkey.
"""

import base64
import hashlib
import json
import secrets
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from device import Browser, Keys, Stopped, words
from keycloak import LOGIN, REALM, Refused, plainly, send

HOME = {"portal": "https://portal.osa.test:8443", "payroll": "https://legacy-gateway.osa.test:8443"}
CODE, CONFIG, ADMIN = "https://code.osa.test:8443/api/v1/repos/identity/settings", "https://signin-config.osa.test:8443", "https://login.osa.test:8444"   # who changes something, who carries it out, and where it works
MANAGED = ("/managed/device.pem", "/managed/device-key.pem") if Path("/managed/device.pem").exists() else None


def say(status, page):
    if status != 200:
        try:
            print("refused:", json.loads(page)["why"])
        except (ValueError, KeyError, TypeError):
            print("refused:", words(page)[:400])
        return 1
    try:
        print(json.dumps(json.loads(page), indent=1) if len(page) > 300 else json.dumps(json.loads(page)))
    except ValueError:
        print(words(page)[:400])
    return 0


def browser(**more):
    ours = Browser(managed=MANAGED, **more)
    if not MANAGED:   # a computer of your own has the passkey, and no session from the office
        ours.cookies.clear()
    return ours


def page(app, path="/", form=None):
    ours = browser()
    try:
        status, _, text = ours.visit(HOME[app] + ("/" if form else path))
        if form and status == 200:
            status, _, text = ours.load(HOME[app] + path, form)
        return status, text
    finally:
        if MANAGED:
            ours.close()


def mine(url, method="GET", body=None):
    """A call with your own certificate, to the code server or to the program that keeps the settings."""
    context = ssl.create_default_context(cafile="/lab/trust.pem")
    context.load_cert_chain("/me.pem", "/me-key.pem")
    request = urllib.request.Request(url, method=method, data=json.dumps(body).encode() if body is not None else None, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, context=context, timeout=20) as got:
            return json.loads(got.read() or b"{}")
    except urllib.error.HTTPError as error:
        raise Refused(error.code, error.read().decode(errors="replace")[:300]) from None


def newest(repo):
    """`last` stands for the change that somebody proposed last, while it's still open."""
    waiting = mine(f"{repo}/pulls?state=open&sort=newest")
    return waiting[0]["number"] if waiting else sys.exit("no change is waiting")


def show(got):
    print(json.dumps(got, indent=1))
    return 0


def session():
    kept = [{"cookie": c.name, "site": c.domain, "a script can read it": not c.has_nonstandard_attr("HttpOnly"), "sent from other sites": c.get_nonstandard_attr("SameSite") != "Strict", "encrypted lines only": c.secure}
            for c in browser().cookies if c.domain.startswith(("portal.", "legacy-gateway."))]
    return show(kept)


def settings():
    held = mine(f"{CODE}/contents/applications.json?ref=main")
    return held, json.loads(base64.b64decode(held["content"]))


def apps():
    _, text = settings()
    return show({"applications": {n: {k: v for k, v in a.items() if k != "key"} for n, a in text["applications"].items()}, "partners": {n: p["domain"] for n, p in text["partners"].items()}, "administrators may": text["administrators"]})


def trust(name, issuer, domain, why):
    key = "".join(x for x in ("" if sys.stdin.isatty() else sys.stdin.read()).splitlines() if "-" not in x[:1])
    if not key:
        print("refused: hand in the partner's public key, such as: sso trust ... < partner.pub")
        return 1
    return propose(f"partner: add {name}", why, lambda text: text["partners"].update({name: {"issuer": issuer, "domain": domain, "role": "expenses-look", "key": key}}))


def register(why):
    new = json.loads(sys.stdin.read())

    def change(text):
        text["scopes"].update(new.get("scopes", {}))
        text["applications"].update(new["applications"])
    return propose("applications: " + ", ".join(sorted(new["applications"])), why, change)


def propose(title, why, change):
    held, text = settings()
    change(text)
    branch = f"change-{int(time.time() * 10)}"
    mine(f"{CODE}/branches", "POST", {"new_branch_name": branch, "old_branch_name": "main"})
    mine(f"{CODE}/contents/applications.json", "PUT", {"branch": branch, "message": title, "sha": held["sha"], "content": base64.b64encode((json.dumps(text, indent=2) + "\n").encode()).decode()})
    pull = mine(f"{CODE}/pulls", "POST", {"base": "main", "head": branch, "title": title, "body": why})
    return show({"proposed": pull["number"], "title": title, "next": f"somebody else runs: sso approve {pull['number']}"})


def scope(app, what, name, why):
    def change(text):
        if what not in ("add", "remove") or app not in text["applications"]:
            sys.exit(f"sso propose takes one of {', '.join(sorted(text['applications']))}, then add or remove")
        scopes = text["applications"][app]["scopes"]
        if (name in scopes) == (what == "add"):
            sys.exit(f"nothing to {what}. {app} has: {', '.join(scopes)}")
        scopes.append(name) if what == "add" else scopes.remove(name)
    return propose(f"{app}: {what} {name}", why, change)


def approve(number):
    if number == "last":
        number = newest(CODE)
    pull = mine(f"{CODE}/pulls/{number}")
    for _ in range(30):   # the program checks it first
        checks = mine(f"{CODE}/commits/{pull['head']['sha']}/status").get("statuses") or []
        if checks and checks[0]["status"] != "pending":
            break
        time.sleep(1)
    if not checks or checks[0]["status"] != "success":
        print("refused:", checks[0]["description"] if checks else "nothing has checked this change yet")
        return 1
    mine(f"{CODE}/pulls/{number}/reviews", "POST", {"event": "APPROVED", "body": "Checked"})
    for _ in range(90):   # the code server may still compare the change with main, or build it a second time: once for the commit and once for the request
        try:
            mine(f"{CODE}/pulls/{number}/merge", "POST", {"Do": "squash"})
            return show({"approved": number, "title": pull["title"], "asked by": pull["user"]["login"], "live": "in a few seconds"})
        except Refused as error:
            if error.code not in (405, 409) or not any(x in error.text.lower() for x in ("try again", "status check")):
                raise
            last = error
            time.sleep(1)
    raise last


def emergency(number, path="/identity-provider/instances"):
    """Two keys from the safe, straight to the administration."""
    folder, verifier, done = Path(f"/safe/emergency-{number}"), secrets.token_urlsafe(48), "http://127.0.0.1/done"
    if not folder.exists():
        print("refused: the safe is closed. Put SAFE=1 in front of ./lab")
        return 1
    ours = Browser(keys=Keys(folder), until=done)
    ours.cookies.clear()
    ask = {"client_id": "emergency-tool", "response_type": "code", "scope": "openid", "redirect_uri": done, "state": secrets.token_hex(8), "code_challenge_method": "S256",
           "code_challenge": plainly(hashlib.sha256(verifier.encode()).digest())}
    status, at, text = ours.visit(f"{LOGIN}/realms/{REALM}/protocol/openid-connect/auth?{urllib.parse.urlencode(ask)}")
    code = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(at).query)).get("code") if status == 0 else None
    if not code:
        raise Stopped(words(text)[:300] or at)
    form = {"grant_type": "authorization_code", "client_id": "emergency-tool", "code": code, "redirect_uri": done, "code_verifier": verifier}
    token = json.loads(send(f"{LOGIN}/realms/{REALM}/protocol/openid-connect/token", "POST", urllib.parse.urlencode(form).encode())[0])["access_token"]
    got = json.loads(send(f"{ADMIN}/admin/realms/{REALM}{path}", headers={"Authorization": f"Bearer {token}"})[0])
    return show({"signed in as": f"emergency-{number}", "partners": {p["alias"]: "on" if p["enabled"] else "off" for p in got}, "next": "say what you did, and put new keys in the safe"})


def alerts():
    file = Path("/evidence/alerts.jsonl")
    print("\n".join(file.read_text().splitlines()[-12:]) if file.exists() else "no alerts")
    return 0


def main(what="help", *rest):
    calls = {
        "open": lambda: say(*page(rest[0], *rest[1:2])), "session": session, "requests": lambda: say(*page("portal", "/requests")),
        "ask": lambda: say(*page("portal", "/ask-app", {"app": rest[0], "scope": rest[1], "why": rest[2]})), "apps": apps,
        "propose": lambda: scope(rest[0], rest[1], rest[2], rest[3]), "trust": lambda: trust(*rest[:4]), "register": lambda: register(rest[0]),
        "approve": lambda: approve(rest[0]), "withdraw": lambda: show({"withdrawn": mine(f"{CODE}/pulls/{int(rest[0])}", "PATCH", {"state": "closed"})["number"]}), "revoke": lambda: show(mine(f"{CONFIG}/revoke", "POST", {"who": rest[0], "disable": rest[1:] == ("off",)})),
        "allow": lambda: show(mine(f"{CONFIG}/allow", "POST", {"who": rest[0]})), "alerts": alerts, "emergency": lambda: emergency(rest[0])}
    if what not in calls:
        print(__doc__.strip())
        return 0 if what in ("help", "--help", "-h") else 2
    try:
        return calls[what]()
    except (Stopped, Refused) as no:
        print("refused:", no)
    except OSError as error:
        print("refused: the network has no way from this desk to that service" if "timed out" in str(error) or "unreachable" in str(error) else f"refused: {error}")
    except (IndexError, KeyError, TypeError) as error:
        print("something is missing, or has another name. See: sso help" + (f" ({error})" if isinstance(error, KeyError) else ""))
    return 1


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
