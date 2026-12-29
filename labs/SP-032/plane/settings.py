"""
Keeps the sign-in service as two people approved it. The applications, what each may ask for, the partners and the administrators' rights are text in
identity/settings on the code server. A change goes live from its main branch, after a second person's yes. What somebody changes around that is put back, with an
alert. Security operations end somebody's sessions here, and an emergency account that signs in raises an alert.
"""

import base64
import json
import re
import threading
import time
from pathlib import Path

from common import No, keep, keep_fresh, note, program_call, serve, stamp
from keycloak import Client, Refused, plainly, unpacked

REPO, LOG, ALERTS = "https://code.osa.test:8443/api/v1/repos/identity/settings", "/evidence/settings.jsonl", "/evidence/alerts.jsonl"
STATE, MAY, turn = Path("/state/settings.json"), Path("/lab/may-revoke"), threading.RLock()
state = json.loads(STATE.read_text()) if STATE.exists() else {"main": None, "live": None, "tried": [], "before": None, "seen": int(time.time() * 1000)}
me = Client("signin-config", key="/keys/key.pem")
KINDS = {"web": {"kind", "owner", "address", "scopes", "roles", "key"},   # runs on a server of ours, for our own people on managed computers
         "phone": {"kind", "owner", "address", "scopes", "roles"},          # runs on customers' phones, which can keep no key of ours. PKCE and the token's own key do the work
         "program": {"kind", "owner", "scopes", "key"}}                     # another system, with nobody signed in
APP_NAME, SCOPE_NAME = re.compile(r"[a-z][a-z-]{2,30}"), re.compile(r"[a-z]+\.[a-z]+")
DOMAIN = re.compile(r"[a-z0-9-]+(\.[a-z0-9-]+)+")


def alert(what, **more):
    note(ALERTS, alert=what, case="omar", **more)


def a_key(text):
    return len(unpacked(text.translate(str.maketrans("+/", "-_")))) == 120


def wrong(new):
    """What keeps these settings from going live, in words."""
    out, scopes = [], new["scopes"]
    for name, app in new["applications"].items():
        if not APP_NAME.fullmatch(name):
            out.append(f"{name[:30]} isn't a name for an application")
        if not app.get("owner"):
            out.append(f"{name} has no owner")
        kind = app.get("kind", "web")
        if kind not in KINDS:
            out.append(f"{name} is of a kind that nobody knows")
            continue
        if kind != "program" and not re.fullmatch(r"https://[a-z0-9-]+\.osa\.test:8443", app.get("address", "")):
            out.append(f"{name} needs one exact address of ours, without a wildcard")
        if more := set(app) - KINDS[kind]:
            out.append(f"{name} has a setting that nobody knows, or that isn't for its kind: {sorted(more)}")
        if kind == "phone" and set(app["roles"]) - {"customer"}:
            out.append(f"{name} is on customers' own phones, so it gets the customer's role alone")
        out += [f"{name} asks for {s}, which no API has" for s in app["scopes"] if s not in scopes]
        if kind != "phone" and not a_key(app.get("key", "")):
            out.append(f"{name} has no key on P-384 to sign in with")
    for name, partner in new["partners"].items():
        if not DOMAIN.fullmatch(partner["domain"]) or f".{partner['domain']}".endswith(".osa.test"):
            out.append(f"partner {name[:30]} may only speak for a domain of its own, and {partner['domain'][:40]} isn't one")
        if not APP_NAME.fullmatch(name) or not re.fullmatch(r"https://[a-z0-9.-]+(:[0-9]+)?", partner["issuer"]) or not a_key(partner.get("key", "")):
            out.append(f"partner {name[:30]} needs a name, one issuer and its key on P-384")
        if not partner["role"].endswith("-look"):
            out.append(f"the people of a partner may only look. {partner['role'][:40]} is more than that")
    out += [f"{s} isn't a name for a scope" for s in scopes if not SCOPE_NAME.fullmatch(s)]
    out += [f"an administrator may only look. {r} is more than that" for r in new["administrators"] if not r.startswith(("view-", "query-"))]
    return out


def read(commit):
    return json.loads(base64.b64decode(program_call(f"{REPO}/contents/applications.json?ref={commit}")["content"]))


def jwk(der):
    raw = base64.b64decode(der)[-96:]
    return {"kty": "EC", "crv": "P-384", "use": "sig", "alg": "ES384", "kid": "1", "x": plainly(raw[:48]), "y": plainly(raw[48:])}


def named(file):
    """Programs of other labs that may end somebody's sessions, one to a line. The lab that brings such a program writes its name there."""
    return file.read_text().split() if file.exists() else []


def as_client(name, app, flows):
    """One application, as the sign-in service has to have it. The rules that hold for all of them stand here, and no file can switch them off."""
    kind, stopped = app.get("kind", "web"), name in state.get("stopped", [])
    if kind == "program":
        return {"clientId": name, "protocol": "openid-connect", "enabled": not stopped, "publicClient": False, "standardFlowEnabled": False, "implicitFlowEnabled": False, "directAccessGrantsEnabled": False,
                "serviceAccountsEnabled": True, "fullScopeAllowed": False, "clientAuthenticatorType": "client-jwt", "redirectUris": [], "webOrigins": [], "attributes": {
                    "dpop.bound.access.tokens": "true", "oauth2.device.authorization.grant.enabled": "false", "token.endpoint.auth.signing.alg": "ES384", "use.jwks.string": "true",
                    "jwks.string": json.dumps({"keys": [jwk(app["key"])]})}}
    if kind == "phone":
        return {"clientId": name, "protocol": "openid-connect", "enabled": not stopped, "publicClient": True, "standardFlowEnabled": True, "implicitFlowEnabled": False, "directAccessGrantsEnabled": False,
                "serviceAccountsEnabled": False, "fullScopeAllowed": False, "consentRequired": False, "redirectUris": [app["address"] + "/signed-in"], "webOrigins": [],
                "authenticationFlowBindingOverrides": {"browser": flows["passkey"]}, "attributes": {
                    "pkce.code.challenge.method": "S256", "require.pushed.authorization.requests": "true", "dpop.bound.access.tokens": "true", "oauth2.device.authorization.grant.enabled": "false"}}
    flow = flows["managed device"]
    return {"clientId": name, "protocol": "openid-connect", "enabled": not stopped, "publicClient": False, "standardFlowEnabled": True, "implicitFlowEnabled": False, "directAccessGrantsEnabled": False,
            "serviceAccountsEnabled": False, "fullScopeAllowed": False, "consentRequired": False, "clientAuthenticatorType": "client-jwt", "redirectUris": [app["address"] + "/signed-in"], "webOrigins": [],
            "authenticationFlowBindingOverrides": {"browser": flow}, "attributes": {
                "pkce.code.challenge.method": "S256", "require.pushed.authorization.requests": "true", "dpop.bound.access.tokens": "true", "oauth2.device.authorization.grant.enabled": "false",
                "token.endpoint.auth.signing.alg": "ES384", "use.jwks.string": "true", "jwks.string": json.dumps({"keys": [jwk(app["key"])]}),
                "backchannel.logout.url": app["address"] + "/sign-out", "backchannel.logout.session.required": "true"}}


def as_partner(name, partner):
    """A partner's sign-in service: its issuer and key are written down here, and its people may only have addresses of their own domain."""
    lines = [partner["key"][n:n + 64] for n in range(0, len(partner["key"]), 64)]
    return {"alias": name, "providerId": "oidc", "enabled": True, "hideOnLogin": True, "trustEmail": False, "firstBrokerLoginFlowAlias": "partner first time", "config": {
        "issuer": partner["issuer"], "authorizationUrl": partner["issuer"] + "/authorize", "tokenUrl": partner["issuer"] + "/token", "clientId": "osa-labs", "clientAuthMethod": "private_key_jwt", "clientAssertionSigningAlg": "ES384",
        "validateSignature": "true", "useJwksUrl": "false", "publicKeySignatureVerifier": "\n".join(["-----BEGIN PUBLIC KEY-----", *lines, "-----END PUBLIC KEY-----", ""]), "publicKeySignatureVerifierKeyId": "1",
        "pkceEnabled": "true", "pkceMethod": "S256", "filteredByClaim": "true", "claimFilterName": "email", "claimFilterValue": r"[a-z.]+@" + partner["domain"].replace(".", r"\."), "syncMode": "FORCE",
        "defaultScope": "openid email", "disableUserInfo": "true"}}


def differs(want, have, at=""):
    """The settings that aren't as they were approved."""
    out = []
    for key, value in want.items():
        got = (have or {}).get(key)
        if isinstance(value, dict):
            out += differs(value, got, f"{at}{key} ")
        elif got != value and not (value == "false" and got is None):
            out.append(at + key)
    return out


def rights():
    own = me.admin("/clients?clientId=realm-management")[0]["id"]
    group = next(g["id"] for g in me.admin("/groups?exact=true&search=identity-admin") if g["name"] == "identity-admin")
    return own, f"/groups/{group}/role-mappings/clients/{own}"


def partners(new, found):
    there = {p["alias"]: p for p in me.admin("/identity-provider/instances")}
    for name in [n for n, p in there.items() if p["enabled"] and n not in new["partners"]]:
        found.append(f"partner {name}, which nobody approved")
        me.admin(f"/identity-provider/instances/{name}", "PUT", {**there[name], "enabled": False})
    for name, partner in new["partners"].items():
        want, have = as_partner(name, partner), there.get(name)
        if have and (changed := differs(want, have)):
            found.append(f"partner {name}: {', '.join(changed)}")
            me.admin(f"/identity-provider/instances/{name}", "PUT", {**have, **want, "config": {**have["config"], **want["config"]}})
        elif not have:
            found.append(f"partner {name}")
            me.admin("/identity-provider/instances", "POST", want)
            says = {"kind": "partner", "source": "the partner's own sign-in service", "owner": "noor", "basis": "contract with the partner"}
            for what, kind, config in [(k, "hardcoded-attribute-idp-mapper", {"attribute": k, "attribute.value": v}) for k, v in says.items()] + [("one role", "oidc-hardcoded-role-idp-mapper", {"role": partner["role"]})]:
                me.admin(f"/identity-provider/instances/{name}/mappers", "POST", {"name": what, "identityProviderAlias": name, "identityProviderMapper": kind, "config": {"syncMode": "FORCE", **config}})


def compare(new):
    """Brings the sign-in service to what was approved, and says what was different."""
    found, flows = [], {f["alias"]: f["id"] for f in me.admin("/authentication/flows")}
    scopes = {s["name"]: s["id"] for s in me.admin("/client-scopes")}
    for name, scope in new["scopes"].items():
        if name not in scopes:
            found.append(f"scope {name}")
            scopes[name] = me.admin("/client-scopes", "POST", {"name": name, "description": scope["says"], "protocol": "openid-connect", "attributes": {"include.in.token.scope": "true", "display.on.consent.screen": "false"},
                "protocolMappers": [{"name": "for", "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper", "config": {"included.custom.audience": scope["api"], "access.token.claim": "true", "id.token.claim": "false"}}]})["made"]
    clients = {c["clientId"]: c for c in me.admin("/clients?max=500")}
    for name, app in new["applications"].items():
        want, have = as_client(name, app, flows), clients.get(name)
        if not have:
            found.append(f"application {name}")
            tells = {"name": "roles", "protocol": "openid-connect", "protocolMapper": "oidc-usermodel-realm-role-mapper",   # an API that checks roles finds them in the token
                     "config": {"claim.name": "roles", "multivalued": "true", "jsonType.label": "String", "id.token.claim": "true", "access.token.claim": "true"}}
            how = {"name": "method", "protocol": "openid-connect", "protocolMapper": "oidc-amr-mapper", "config": {"id.token.claim": "true", "access.token.claim": "true"}}   # and how the person signed in (RFC 8176)
            have = {"id": me.admin("/clients", "POST", {**want, "protocolMappers": [tells, how]})["made"]}
        elif changed := differs(want, have):
            found.append(f"application {name}: {', '.join(changed)}")
            me.admin(f"/clients/{have['id']}", "PUT", {**have, **want, "attributes": {**have["attributes"], **want["attributes"]}})
        at = f"/clients/{have['id']}"
        may = {s["name"]: s["id"] for s in me.admin(f"{at}/optional-client-scopes")}
        always = {s["name"]: s["id"] for s in me.admin(f"{at}/default-client-scopes")}
        for extra in [s for s in may if s not in app["scopes"]]:   # the server gives a new application a few of its own. Ours start with none
            found += [f"application {name}: may ask for {extra}"] if extra in new["scopes"] else []
            me.admin(f"{at}/optional-client-scopes/{may[extra]}", "DELETE")
        for extra in [s for s in always if s in new["scopes"] or s == "kc-admin-api"]:
            found.append(f"application {name}: always has {extra}")
            me.admin(f"{at}/default-client-scopes/{always[extra]}", "DELETE")
        for missing in [s for s in app["scopes"] if s not in may]:
            found.append(f"application {name}: scope {missing}")
            me.admin(f"{at}/optional-client-scopes/{scopes[missing]}", "PUT")
        have_roles = {r["name"]: r for r in me.admin(f"{at}/scope-mappings/realm")}
        if set(have_roles) != set(app.get("roles", ())):
            found.append(f"application {name}: roles")
            if gone := [r for n, r in have_roles.items() if n not in app.get("roles", ())]:
                me.admin(f"{at}/scope-mappings/realm", "DELETE", gone)
            me.admin(f"{at}/scope-mappings/realm", "POST", [me.admin(f"/roles/{r}") for r in app.get("roles", ())])
    if state["before"] is not None:   # what other labs had registered when this one came is theirs
        for name in [c for c, d in clients.items() if d["enabled"] and c not in new["applications"] and c not in state["before"]]:
            found.append(f"application {name}, which nobody approved")
            clients[name] = {**clients[name], "enabled": False}   # kept, or the next lines would write the old copy back and switch it on again
            me.admin(f"/clients/{clients[name]['id']}", "PUT", clients[name])
    for name, client in clients.items():   # a password sent by a program, or a code typed on another device, opens nothing here
        old_ways = [k for k, on in (("a password", client.get("directAccessGrantsEnabled")), ("a device code", client.get("attributes", {}).get("oauth2.device.authorization.grant.enabled") == "true")) if on]
        if old_ways and name not in new["applications"]:
            found.append(f"application {name}: signs in with {' and '.join(old_ways)}")
            me.admin(f"/clients/{client['id']}", "PUT", {**client, "directAccessGrantsEnabled": False, "attributes": {**client.get("attributes", {}), "oauth2.device.authorization.grant.enabled": "false"}})
    partners(new, found)
    own, path = rights()
    have = {r["name"]: r for r in me.admin(path)}
    if set(have) != set(new["administrators"]):
        found.append("the administrators' rights")
        me.admin(path, "POST", [me.admin(f"/clients/{own}/roles/{r}") for r in new["administrators"] if r not in have])
        if gone := [r for n, r in have.items() if n not in new["administrators"]]:
            me.admin(path, "DELETE", gone)
    return found


def pull_of(commit):
    """Who proposed a change, and who approved it."""
    try:
        pull = program_call(f"{REPO}/commits/{commit}/pull")
        said = program_call(f"{REPO}/pulls/{pull['number']}/reviews")
        return {"pull": pull["number"], "asked by": pull["user"]["login"], "approved by": sorted({r["user"]["login"] for r in said if r["state"] == "APPROVED"})}
    except No:
        return {"pull": None, "asked by": "the setup", "approved by": []}


def follow():
    for pull in program_call(f"{REPO}/pulls?state=open") if state["main"] else []:
        if (commit := pull["head"]["sha"]) not in state["tried"]:
            try:
                found = wrong(read(commit))
            except (No, KeyError, TypeError, ValueError, AttributeError) as error:
                found = [f"this file can't be read: {type(error).__name__}"]
            program_call(f"{REPO}/statuses/{commit}", "POST", {"context": "settings", "state": "failure" if found else "success", "description": ("; ".join(found) or "every application has an owner, a key and an exact address")[:250]})
            note(LOG, did="checked", pull=pull["number"], by=pull["user"]["login"], wrong=found)
            state["tried"] = [*state["tried"], commit][-100:]
    commit = program_call(f"{REPO}/branches/main")["commit"]["id"]
    if commit == state["main"]:
        return
    new, old = read(commit), state["live"]
    if found := wrong(new):
        note(LOG, did="not live", commit=commit[:10], wrong=found)
    else:
        if state["before"] is None:
            state["before"] = [c["clientId"] for c in me.admin("/clients?max=500")]
        done, who = compare(new), pull_of(commit)
        note(LOG, did="live", commit=commit[:10], changed=done, **who)
        for name, app in new["applications"].items() if old else ():
            before = old["applications"].get(name)
            for scope in [s for s in app["scopes"] if s not in (before or {"scopes": []})["scopes"]]:
                alert("an application was given a new scope" if before else "a new application was given a scope", application=name, scope=scope, **who)
        for name in [n for n, p in new["partners"].items() if old and p != old["partners"].get(n)]:
            alert("a partner was approved, or changed", partner=name, domain=new["partners"][name]["domain"], **who)
        state["live"] = new
    state["main"] = commit


def watch():
    """Emergency accounts are for a day when nothing else works, so each use is an alert."""
    since, seen, group = state["seen"], state.get("events", []), next(g["id"] for g in me.admin("/groups?exact=true&search=emergency") if g["name"] == "emergency")
    for account_ in me.admin(f"/groups/{group}/members"):
        for event in me.admin(f"/events?type=LOGIN&max=20&user={account_['id']}"):
            mark = f"{event['time']} {event.get('sessionId')}"
            if event["time"] >= since and mark not in seen:
                seen = [*seen, mark][-50:]
                alert("an emergency account signed in", account=account_["username"], source=event.get("ipAddress"), at=stamp(event["time"] / 1000))
    state["events"] = seen


def rounds():
    ready, last = False, 0
    while True:
        try:
            with turn:
                follow()
                if state["live"] and time.time() - last > 8:
                    last = time.time()
                    if found := compare(state["live"]):
                        note(LOG, did="put back", changed=found)
                        alert("the sign-in service differed from what was approved, and was put back", changed=found)
                    watch()
                keep(STATE, state)
                if state["live"] and not ready:
                    ready = True
                    print("signin-config is ready", flush=True)
        except (OSError, No, Refused, KeyError, ValueError, StopIteration, TypeError) as error:   # the next round comes
            print("error:", type(error).__name__, str(error)[:200], flush=True)
        time.sleep(2)


def account(who):
    got = me.admin(f"/users?exact=true&username={who}") if re.fullmatch(r"[a-z0-9-]{2,30}", who) else []
    if not got:
        raise No(404, "nobody has that name here")
    return got[0]


def revoke(call):
    """Ends somebody's sign-in: their sessions, the tokens that go with them, and with `disable` the account as well."""
    user = account(call.body["who"])
    if call.body.get("disable"):
        me.admin(f"/users/{user['id']}", "PUT", {**user, "enabled": False})
    me.admin(f"/users/{user['id']}/logout", "POST")   # every application where it was in use is told
    ways = [{"kind": c["type"], "name": c.get("userLabel"), "made": stamp(c["createdDate"] / 1000)} for c in me.admin(f"/users/{user['id']}/credentials")]
    note(LOG, did="revoked", who=user["username"], by=call.person or call.program, disabled=bool(call.body.get("disable")))
    return {"revoked": user["username"], "account": "off" if call.body.get("disable") else "on", "ways to sign in, to check with them": ways}


def stop(name, off, by):
    """Closes an application, or opens it again. Its sessions and refresh tokens end with it, and the comparison leaves it closed."""
    if name not in (state["live"] or {"applications": {}})["applications"]:
        raise No(404, "no approved application has that name")
    state["stopped"] = sorted(set(state.get("stopped", [])) - {name} | ({name} if off else set()))
    keep(STATE, state)
    if off:
        ident = me.admin(f"/clients?clientId={name}")[0]["id"]
        for session in me.admin(f"/clients/{ident}/user-sessions?max=500"):
            me.admin(f"/sessions/{session['id']}", "DELETE")
    compare(state["live"])
    note(LOG, did="application closed" if off else "application opened again", application=name, by=by)
    return {"application": name, "is": "closed" if off else "open"}


def answer(call):
    if call.path in ("/revoke", "/allow") and call.method == "POST":
        by = call.person or call.program
        if by != "omar" and not (call.path == "/revoke" and "who" in call.body and not call.body.get("disable") and call.program in named(MAY)):
            raise No(403, f"{call.person or 'a program'} doesn't end anybody's sessions. Security operations do")
        with turn:
            if "application" in call.body:
                return stop(call.body["application"], call.path == "/revoke", by)
            if call.path == "/revoke":
                return revoke(call)
            user = account(call.body["who"])
            me.admin(f"/users/{user['id']}", "PUT", {**user, "enabled": True})
            note(LOG, did="allowed again", who=user["username"], by=by)
            return {"allowed": user["username"]}
    raise No(404, "nothing here answers to that")


if __name__ == "__main__":
    keep_fresh()
    threading.Thread(target=rounds, daemon=True).start()
    serve(answer, callers="/lab/trust.pem")
