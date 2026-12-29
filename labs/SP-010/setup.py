"""
What this lab adds to the realm: the roles, the applications, how people prove who they are, and the partner. Run again, it repairs what is missing.
"""

import json
import sys
from pathlib import Path
from urllib.parse import quote

sys.path.insert(0, "/sign-in")
from keycloak import LOGIN, REALM, Client, public  # noqa: E402

company, me = json.loads(Path("/company.json").read_text()), Client("setup", key="/setup/key.pem", realm="master")
URN = "urn:osa:params:scim:schemas:extension:lab:1.0:User:"


def flow(name, parts):
    """A sign-in flow of our own: each part is a check, or a group of checks with a name. One that a stopped setup left half made could let people in without a check, so it's made again."""
    there = next((f for f in me.admin("/authentication/flows") if f["alias"] == name), None)
    if there and there.get("description") == "whole":
        return
    if there:
        me.admin(f"/authentication/flows/{there['id']}", "DELETE")
    body = {"alias": name, "providerId": "basic-flow", "topLevel": True, "builtIn": False}
    made = me.admin("/authentication/flows", "POST", {**body, "description": "not finished"})["made"]
    fill(name, name, parts)
    me.admin(f"/authentication/flows/{made}", "PUT", {**body, "id": made, "description": "whole"})


def fill(top, name, parts):
    path = f"/authentication/flows/{quote(name)}/executions"
    for what, need, inside in parts:
        if isinstance(inside, list):
            made = me.admin(path + "/flow", "POST", {"alias": what, "type": "basic-flow", "provider": "", "description": ""})["made"]
            mine = next(e for e in me.admin(path) if e.get("flowId") == made)
        else:
            made = me.admin(path + "/execution", "POST", {"provider": what})["made"]
            mine = next(e for e in me.admin(path) if e["id"] == made)
        me.admin(path, "PUT", {**mine, "requirement": need})
        if isinstance(inside, list):
            fill(top, what, inside)
        elif inside:
            me.admin(f"/authentication/executions/{made}/config", "POST", {"alias": f"{name} {what}", "config": inside})


def flows():
    level = "conditional-level-of-authentication"
    flow("passkey", [("auth-cookie", "ALTERNATIVE", None), ("identity-provider-redirector", "ALTERNATIVE", None), ("a key", "ALTERNATIVE", [
        ("this device", "CONDITIONAL", [(level, "REQUIRED", {"loa-condition-level": "1", "loa-max-age": "36000"}), ("webauthn-authenticator-passwordless", "REQUIRED", None)]),
        ("a second key", "CONDITIONAL", [(level, "REQUIRED", {"loa-condition-level": "2", "loa-max-age": "3600"}), ("webauthn-authenticator", "REQUIRED", None)])])])
    flow("first day", [("auth-username-password-form", "REQUIRED", None)])   # the code that came to the phone, once, to enrol a passkey and for nothing else
    flow("partner first time", [("idp-create-user-if-unique", "REQUIRED", None)])   # somebody who is here already is never joined to a partner's account
    return {f["alias"]: f["id"] for f in me.admin("/authentication/flows")}


def profile():
    """No account without a source, an owner and a reason in law: the directory itself refuses one."""
    now = me.admin("/users/profile")
    there = {a["name"] for a in now["attributes"]}
    for name, says in (("kind", "Which sort of identity this is"), ("source", "The record that this account follows"), ("owner", "Who answers for it"), ("basis", "The basis in law for keeping it")):
        if name not in there:
            now["attributes"].append({"name": name, "displayName": says, "required": {"roles": ["admin"]}, "permissions": {"view": ["admin"], "edit": ["admin"]},
                                      "validations": {"length": {"min": 2, "max": 80}}, "annotations": {"kc.scim.schema.attribute": URN + name}})
    me.admin("/users/profile", "PUT", now)


def roles():
    for name, role in company["roles"].items():
        me.admin("/roles", "POST", {"name": name, "description": role["says"]}, fine=(409,))
        me.admin("/groups", "POST", {"name": name}, fine=(409,))
    groups = {g["name"]: g["id"] for g in me.admin("/groups?max=100")}
    for name in company["roles"]:
        me.admin(f"/groups/{groups[name]}/role-mappings/realm", "POST", [me.admin(f"/roles/{name}")])
    own = client_id("realm-management")
    if own:
        me.admin(f"/groups/{groups['identity-admin']}/role-mappings/clients/{own}", "POST", [me.admin(f"/clients/{own}/roles/realm-admin")])


def client_id(name):
    got = me.admin(f"/clients?clientId={name}")
    return got[0]["id"] if got else None


def client(name, key=None, scope=(), manage=(), mappers=(), **more):
    """One application or program. It signs in with a key of its own, and learns only the roles that concern it."""
    body = {"clientId": name, "protocol": "openid-connect", "standardFlowEnabled": bool(more.get("redirectUris")), "implicitFlowEnabled": False, "directAccessGrantsEnabled": False, "fullScopeAllowed": False,
            "serviceAccountsEnabled": bool(manage), "publicClient": not key, **more}
    said = {"pkce.code.challenge.method": "S256"} if more.get("redirectUris") else {}
    if key:
        body["clientAuthenticatorType"] = "client-jwt"
        said |= {"token.endpoint.auth.signing.alg": "ES384", "use.jwks.string": "true", "jwks.string": json.dumps({"keys": [public(Path(f"/keys/{key}/key.pub").read_text())]})}
    body["attributes"] = said | more.get("attributes", {})
    ident = client_id(name)
    if ident:
        me.admin(f"/clients/{ident}", "PUT", {"id": ident, **body})
    else:
        body["protocolMappers"] = list(mappers)
        ident = me.admin("/clients", "POST", body)["made"]
    if scope:
        me.admin(f"/clients/{ident}/scope-mappings/realm", "POST", [me.admin(f"/roles/{r}") for r in scope])
    if manage:
        me.may_administer(ident)
        own = client_id("realm-management")
        rights = [me.admin(f"/clients/{own}/roles/{r}") for r in manage]
        me.admin(f"/clients/{ident}/scope-mappings/clients/{own}", "POST", rights)
        if body["serviceAccountsEnabled"] and key:
            who = me.admin(f"/clients/{ident}/service-account-user")["id"]
            me.admin(f"/users/{who}/role-mappings/clients/{own}", "POST", rights)
    return ident


def mapper(name, kind, **config):
    return {"name": name, "protocol": "openid-connect", "protocolMapper": kind, "config": {k.replace("_", "."): v for k, v in config.items()}}


def applications(flow_ids):
    tells = [mapper("roles", "oidc-usermodel-realm-role-mapper", claim_name="roles", multivalued="true", jsonType_label="String", id_token_claim="true", access_token_claim="false"),
             mapper("kind", "oidc-usermodel-attribute-mapper", user_attribute="kind", claim_name="kind", jsonType_label="String", id_token_claim="true", access_token_claim="false")]
    for app, rules in json.loads(Path("/apps.json").read_text()).items():
        at = f"https://{app}.osa.test:8443"
        client(app, key=app, redirectUris=[f"{at}/signed-in"], scope=sorted({r for may in rules.values() for r in may}), mappers=tells,
               attributes={"backchannel.logout.url": f"{at}/sign-out", "backchannel.logout.session.required": "true"})
    client("enrol", key="people", redirectUris=["https://people.osa.test:8443/signed-in"], authenticationFlowBindingOverrides={"browser": flow_ids["first day"]}, mappers=tells)
    client("people-service", key="people", manage=("manage-users", "view-users", "query-users", "query-groups"),
           mappers=[mapper("scim", "oidc-audience-mapper", included_custom_audience=f"{LOGIN}/realms/{REALM}/scim/v2", access_token_claim="true", id_token_claim="false")])
    client("watch", key="watch", manage=("view-events", "view-users"))
    # An administrator signs in as themselves, always with both keys, and holds the rights for five minutes at a time
    own = client_id("realm-management")
    tool = client("admin-tool", redirectUris=["http://127.0.0.1/done"], attributes={"minimum.acr.value": "2"})
    me.may_administer(tool)
    me.admin(f"/clients/{tool}/scope-mappings/clients/{own}", "POST", [me.admin(f"/clients/{own}/roles/realm-admin")])


def partner():
    """The issuer and its key are written down here. Its people may only have addresses of their own domain, and all get one role, whatever the partner says."""
    at = "https://partner.osa.test:8443"
    body = {"alias": "partner", "displayName": "Our accountants", "providerId": "oidc", "enabled": True, "hideOnLogin": True, "trustEmail": False, "firstBrokerLoginFlowAlias": "partner first time", "config": {
        "issuer": at, "authorizationUrl": f"{at}/authorize", "tokenUrl": f"{at}/token", "clientId": "osa-labs", "clientAuthMethod": "private_key_jwt", "clientAssertionSigningAlg": "ES384",
        "validateSignature": "true", "useJwksUrl": "false", "publicKeySignatureVerifier": Path("/keys/partner/key.pub").read_text(), "publicKeySignatureVerifierKeyId": "1", "pkceEnabled": "true", "pkceMethod": "S256",
        "filteredByClaim": "true", "claimFilterName": "email", "claimFilterValue": r"[a-z.]+@accountants\.example", "syncMode": "FORCE", "defaultScope": "openid email", "disableUserInfo": "true"}}
    if me.admin("/identity-provider/instances/partner", fine=(404,)):
        me.admin("/identity-provider/instances/partner", "PUT", {**me.admin("/identity-provider/instances/partner"), **body})
        return
    me.admin("/identity-provider/instances", "POST", body)
    kind = {**company["kinds"]["partner"], "kind": "partner", "owner": "paul"}
    for name in ("kind", "source", "owner", "basis"):
        me.admin("/identity-provider/instances/partner/mappers", "POST", {"name": name, "identityProviderAlias": "partner", "identityProviderMapper": "hardcoded-attribute-idp-mapper",
                                                                        "config": {"syncMode": "FORCE", "attribute": name, "attribute.value": kind[name]}})
    me.admin("/identity-provider/instances/partner/mappers", "POST", {"name": "one role", "identityProviderAlias": "partner", "identityProviderMapper": "oidc-hardcoded-role-idp-mapper",
                                                                    "config": {"syncMode": "FORCE", "role": "expenses-look"}})


def administrators():
    """The one role that the people service can't give. It follows the job in the HR records, each time the setup runs."""
    for name in (n for n, r in company["roles"].items() if r.get("from")):
        ident = next(g["id"] for g in me.admin(f"/groups?exact=true&search={quote(name)}") if g["name"] == name)
        have = {m["username"]: m["id"] for m in me.admin(f"/groups/{ident}/members")}
        records = json.loads(Path("/people/people.json").read_text())["records"]
        want = {who for who, r in records.items() if name in company["jobs"].get(r["job"], ()) and not r.get("closed")}
        for who in want - set(have):
            me.admin(f"/users/{me.admin(f'/users?exact=true&username={who}')[0]['id']}/groups/{ident}", "PUT")
        for who in set(have) - want:
            me.admin(f"/users/{have[who]}/groups/{ident}", "DELETE")
            me.admin(f"/users/{have[who]}/logout", "POST")
        print(f"{name}: {', '.join(sorted(want))}")


if __name__ == "__main__":
    if sys.argv[1:] == ["administrators"]:
        sys.exit(administrators())
    profile()
    roles()
    ids = flows()
    me.admin("", "PUT", {"realm": REALM, "browserFlow": "passkey"})
    applications(ids)
    partner()
    print("the realm knows the roles, the applications and the partner")
