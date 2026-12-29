#!/usr/local/bin/python
"""
The command `api`. What it can do depends on whose desk it is on.

  Lea, a customer with the shop's app on a phone
  api enrol                             make your passkey, with the code that came to your phone
  api orders [HOW-MANY]                 your orders. The app signs you in when it has to
  api order NUMBER                      one order
  api buy PRODUCT HOW-MANY [NOTE]       tea, coffee or honey
  api picture NUMBER ADDRESS            ask the API to fetch a picture of the delivery from an address
  api rate CURRENCY                     today's rate, such as: api rate CHF
  api refund NUMBER                     what the service desk may do
  api call METHOD PATH [JSON]           any call, with your token and a fresh proof, such as: api call GET /v2/orders/7
  api again                             send your last call once more, word for word
  api token                             what the app's token says

  Tom, whose firm runs the warehouse
  api sent NUMBER PARCEL                say that an order has left, with a key and nobody signed in

  Kit, outside
  api stolen METHOD PATH [JSON]         a call with the token that was copied from Lea's phone. The key stayed there
  api try METHOD PATH [HEADER ...]      a call with whatever you like, such as: api try GET /v1/orders

  Ana, Ravi and Ines, who build the API and own it
  api contract                          the operations, who may use each one and whose records it opens
  api ideas                             changes that somebody might propose
  api propose IDEA "WHY"                propose one of them. The build tries every refusal in the contract
  api checks last                       what the build and the register said. A number works too
  api approve last                      approve somebody else's change, once both have passed
  api withdraw NUMBER                   take back a change of your own

  Omar, in security operations
  api calls [HOW-MANY]                  the last calls at the gateway
  api alerts                            ID runs, repeated refusals, daily limits, and addresses the API wouldn't fetch
  api revoke client|person NAME         end the sign-ins and refuse the tokens that are out there, at once
  api allow client|person NAME          let them in again
"""

import base64
import hashlib
import json
import os
import re
import secrets
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import oidc
from device import Browser, Stopped, words
from keycloak import Refused, plainly, unpacked
from sso import CODE, CONFIG, mine, show

HOME, REPO, KEEPER, APP = "https://api.osa.test:8443", CODE.replace("identity/settings", "apis/orders"), "https://api.osa.test:8444", Path("/device/shop-app")


class Phone(oidc.SignIn):
    """The shop's app. A phone can keep no secret of ours, so it names itself, and PKCE and the token's own key do the rest."""

    def itself(self):
        return {"client_id": self.app}


def app():
    os.umask(0o077)
    APP.mkdir(exist_ok=True)
    oidc.PROOF = str(APP / "key.pem")
    return Phone("shop-app", "https://shop-app.osa.test:8443", ["orders.read", "orders.write"])


def signed_in():
    """A token that is still good: the one in hand, a renewed one, or a new sign-in with the passkey."""
    ours, kept = app(), APP / "tokens"
    got = json.loads(kept.read_text()) if kept.exists() else {}
    if got.get("until", 0) < time.time():
        try:
            fresh = ours.post("token", grant_type="refresh_token", refresh_token=got["refresh_token"]) if got.get("refresh_token") else None
        except Refused:
            fresh = None
        if not fresh:
            state, nonce, verifier = (secrets.token_urlsafe(32) for _ in range(3))
            browser = Browser(until=ours.back)
            try:
                _, url, page = browser.visit(f"{oidc.OIDC}/auth?" + urllib.parse.urlencode({"client_id": ours.app, "request_uri": ours.question(state, nonce, verifier)}))
            finally:
                browser.close()
            said = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
            if said.get("state") != state or "code" not in said:
                raise Stopped(words(page)[:300] or "the sign-in service gave no code")
            fresh = ours.redeem(said["code"], verifier)
        got = {**fresh, "until": time.time() + fresh["expires_in"] - 20}
        kept.write_text(json.dumps(got))
    return got["access_token"]


def warehouse():
    """Another system with a key of its own. Nobody is signed in."""
    oidc.KEY = "/warehouse/key.pem"
    ours = oidc.SignIn("warehouse", "")
    return ours.post("token", grant_type="client_credentials", scope="orders.send")["access_token"]


def go(method, path, body=None, headers=None):
    """One call as it stands. The status, the answer and the headers."""
    request = urllib.request.Request(HOME + path, method=method, data=body.encode() if body is not None else None, headers={**({"Content-Type": "application/json"} if body is not None else {}), **(headers or {})})
    try:
        with urllib.request.urlopen(request, context=ssl.create_default_context(cafile="/lab/ca.pem"), timeout=20) as got:
            return got.status, got.read().decode(), got.headers
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode(errors="replace"), error.headers


def say(got):
    status, text, _ = got
    print(status, text.strip()[:3000])
    return 0 if status == 200 else 1


def call(method, path, body=None, token=None):
    method, ours = method.upper(), token is None
    for last in (False, True):
        token = signed_in() if ours else token
        head = {"Authorization": f"DPoP {token}", "DPoP": oidc.proof(method, HOME + path.split("?")[0], token)}
        if APP.exists():
            (APP / "last").write_text(json.dumps([method, path, body, head]))
        got = go(method, path, body, head)
        if got[0] != 401 or not ours or last:
            return say(got)
        (APP / "tokens").unlink(missing_ok=True)   # the API no longer takes this token, so the app signs in again, once


def token():
    return show({k: v for k, v in json.loads(unpacked(signed_in().split(".")[1])).items() if k in ("iss", "aud", "azp", "scope", "roles", "preferred_username", "iat", "exp", "cnf")})


def stolen(method, path, body=None):
    if not Path("/stolen/tokens").exists():
        raise Stopped("there is nothing to steal until Lea has used the app: ./lab as lea api orders")
    raw = json.loads(Path("/stolen/tokens").read_text())["access_token"]
    oidc.PROOF = "/tmp/own.pem"   # Kit has a key too. It isn't the one that the token names
    return say(go(method.upper(), path, body, {"Authorization": f"DPoP {raw}", "DPoP": oidc.proof(method.upper(), HOME + path.split("?")[0], raw)}))


def held(name, ref="main"):
    got = mine(f"{REPO}/contents/{name}?ref={ref}")
    return got["sha"], base64.b64decode(got["content"]).decode()


def contract():
    for path, says in json.loads(held("openapi.json")[1])["paths"].items():
        for method, one in says.items():
            if isinstance(one, dict):
                rule = one["x-rule"]
                print(f"{method.upper():5} /v2{path:24} {one['operationId']:12} {', '.join(rule.get('roles') or rule['clients']):24} records: {rule['record']:5}" + (f" a day: {rule['day']}" if "day" in rule else ""))
    return 0


def ideas():
    for file in sorted(Path("/ideas").glob("*.json")):
        print(f"{file.stem:20} {json.loads(file.read_text())['title']}")
    return 0


def propose(name, why):
    if not re.fullmatch(r"[a-z-]{3,30}", name) or not Path(f"/ideas/{name}.json").exists():
        raise Stopped("there is no such idea. See: api ideas")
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
    return show({"proposed": pull["number"], "title": idea["title"], "next": f"the build takes about half a minute: api checks {pull['number']}"})


def checked(number):
    """What the build and the register say about a change. It waits for both."""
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


def end(what, kind, name):
    """The sign-in service ends the sessions and the refresh tokens. The gateway refuses the access tokens that are still good."""
    if kind not in ("client", "person"):
        raise Stopped("say client or person, and then the name")
    said = {}
    if what == "revoke":   # at once, whatever the sign-in service does
        said["at the gateway"] = mine(f"{KEEPER}/deny", "POST", {"kind": "clients" if kind == "client" else "people", "name": name})
    return show({**said, "at the sign-in service": mine(f"{CONFIG}/{what}", "POST", {"application": name} if kind == "client" else {"who": name})})


def tail(file, many=12):
    path = Path("/evidence") / file
    print("\n".join(path.read_text().splitlines()[-int(many):]) if path.exists() else "nothing yet")
    return 0


def enrol():
    """A passkey and a spare, made on the sign-in service's own page. A customer's phone reaches nothing else of ours."""
    phone, done, verifier = Path("/phone/messages"), "https://people.osa.test:8443/signed-in", secrets.token_urlsafe(48)
    code = (re.findall(r"your code is (\w+)", phone.read_text() if phone.exists() else "") or [None])[-1]
    if not code:
        raise Stopped("there is no code on your phone")
    browser = Browser(until=done)
    if browser.keys.here("login.osa.test"):
        print("your passkey is on this phone already")
        return 0
    ask = {"client_id": "enrol", "response_type": "code", "scope": "openid", "redirect_uri": done, "state": "x", "nonce": secrets.token_hex(8), "code_challenge_method": "S256",
           "code_challenge": plainly(hashlib.sha256(verifier.encode()).digest())}
    status, _, page = browser.visit(f"{oidc.OIDC}/auth?" + urllib.parse.urlencode(ask), name=os.environ["WHO"], code=code)
    if status:
        raise Stopped(words(page)[:300])
    print("your passkey is on this phone, and a spare key works too. The code counts no longer")
    return 0


def main(what="help", *rest):
    calls = {
        "enrol": enrol, "orders": lambda: call("GET", "/v2/orders" + (f"?limit={int(rest[0])}" if rest else "")), "order": lambda: call("GET", f"/v2/orders/{rest[0]}"),
        "buy": lambda: call("POST", "/v2/orders", json.dumps({"product": rest[0], "quantity": int(rest[1]), "deliver_to": os.environ["WHO"].title(), **({"note": rest[2]} if rest[2:] else {})})),
        "picture": lambda: call("POST", f"/v2/orders/{rest[0]}/picture", json.dumps({"address": rest[1]})), "rate": lambda: call("GET", f"/v2/rates/{rest[0]}"),
        "refund": lambda: call("POST", f"/v2/orders/{rest[0]}/refund"), "call": lambda: call(*rest[:3]), "again": lambda: say(go(*json.loads((APP / "last").read_text()))), "token": token,
        "sent": lambda: call("POST", f"/v2/orders/{rest[0]}/sent", json.dumps({"parcel": rest[1]}), warehouse()), "stolen": lambda: stolen(*rest[:3]),
        "try": lambda: say(go(rest[0].upper(), rest[1], headers=dict(h.split(": ", 1) for h in rest[2:]))), "contract": contract, "routes": lambda: show(mine("https://api-config.osa.test:8443/routes")),
        "ideas": ideas, "propose": lambda: propose(rest[0], rest[1]), "checks": lambda: checks(rest[0]), "approve": lambda: approve(rest[0]),
        "withdraw": lambda: show({"withdrawn": mine(f"{REPO}/pulls/{int(rest[0])}", "PATCH", {"state": "closed"})["number"]}),
        "calls": lambda: tail("calls/calls.jsonl", *rest[:1]), "alerts": lambda: tail("alerts.jsonl"), "revoke": lambda: end("revoke", rest[0], rest[1]), "allow": lambda: end("allow", rest[0], rest[1])}
    if what not in calls:
        print(__doc__.strip())
        return 0 if what in ("help", "--help", "-h") else 2
    try:
        return calls[what]()
    except (Stopped, Refused) as no:
        print("refused:", no)
    except OSError as error:
        reason = str(error)
        print("refused: the network has no way from this desk to that service" if "timed out" in reason or "unreachable" in reason else f"refused: {reason}")
    except (IndexError, KeyError, TypeError, ValueError) as error:
        print("something is missing, or has another name. See: api help" + (f" ({error})" if isinstance(error, KeyError) else ""))
    return 1


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
