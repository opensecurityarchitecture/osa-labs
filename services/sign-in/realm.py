"""
The realm that the labs share, and one account for the setup. The first account that Keycloak came with is deleted at the end.
"""

import json
import sys
import time
from pathlib import Path

from keycloak import BASE, Client, Refused, env, public

KEY = "/setup/key.pem"


def ready():
    until = time.time() + 120
    while time.time() < until:
        try:
            Client("nobody", secret="nothing", realm="master").bearer()
        except Refused as error:
            if error.code in (400, 401):   # it knows no such client, so it's awake
                return
        except OSError:
            pass
        time.sleep(0.5)
    sys.exit("the sign-in service didn't start: docker logs osa-sign-in-server-1, and osa-sign-in-door-1")


REALM = {
    "realm": "lab", "enabled": True, "displayName": "OSA Pattern Labs", "sslRequired": "all", "registrationAllowed": False, "resetPasswordAllowed": False, "loginWithEmailAllowed": False,
    "defaultSignatureAlgorithm": "ES384", "accessTokenLifespan": 300, "ssoSessionIdleTimeout": 3600, "ssoSessionMaxLifespan": 36000, "revokeRefreshToken": True,
    "eventsEnabled": True, "eventsExpiration": 604800, "adminEventsEnabled": True, "adminEventsDetailsEnabled": True, "organizationsEnabled": True, "scimApiEnabled": True,
    "webAuthnPolicyPasswordlessRpEntityName": "OSA labs", "webAuthnPolicyPasswordlessRpId": "login.osa.test", "webAuthnPolicyPasswordlessSignatureAlgorithms": ["ES256"],
    "webAuthnPolicyPasswordlessUserVerificationRequirement": "required", "webAuthnPolicyPasswordlessRequireResidentKey": "Yes", "webAuthnPolicyPasswordlessPasskeysEnabled": True,
}

if __name__ == "__main__":
    ready()
    if env("KC_BOOTSTRAP_ADMIN_CLIENT_SECRET"):
        first = Client("first", secret=env("KC_BOOTSTRAP_ADMIN_CLIENT_SECRET"), realm="master")
        there = first.admin("/clients?clientId=setup", realm="master")
        ident = there[0]["id"] if there else first.admin("/clients", "POST", {
            "clientId": "setup", "serviceAccountsEnabled": True, "standardFlowEnabled": False, "clientAuthenticatorType": "client-jwt",
            "attributes": {"token.endpoint.auth.signing.alg": "ES384", "use.jwks.string": "true", "jwks.string": json.dumps({"keys": [public(Path("/setup/key.pub").read_text())]})}}, realm="master")["made"]
        first.may_administer(ident, "master")
        who = first.admin(f"/clients/{ident}/service-account-user", realm="master")["id"]
        first.admin(f"/users/{who}/role-mappings/realm", "POST", [first.admin("/roles/admin", realm="master")], realm="master")
        me = Client("setup", key=KEY, realm="master")
        me.bearer()
        me.admin(f"/clients/{me.admin('/clients?clientId=first', realm='master')[0]['id']}", "DELETE", realm="master")
    me = Client("setup", key=KEY, realm="master")
    if not me.admin("", fine=(404,)):
        me.ask(f"{BASE}/admin/realms", "POST", REALM)
    if not any(c["providerId"] == "ecdsa-generated" for c in me.admin("/components?type=org.keycloak.keys.KeyProvider")):
        me.admin("/components", "POST", {"name": "sign", "providerId": "ecdsa-generated", "providerType": "org.keycloak.keys.KeyProvider", "parentId": me.admin("")["id"],
                                         "config": {"priority": ["100"], "enabled": ["true"], "active": ["true"], "ecdsaEllipticCurveKey": ["P-384"]}})
    for client in me.admin("/clients"):   # the server brings clients of its own. One of them takes passwords, and the labs need none of them
        if client["clientId"] in ("admin-cli", "security-admin-console", "account", "account-console", "broker") and client["enabled"]:
            me.admin(f"/clients/{client['id']}", "PUT", {**client, "enabled": False})
    for way in ("webauthn-register", "webauthn-register-passwordless"):
        me.admin(f"/authentication/required-actions/{way}", "PUT", {**me.admin(f"/authentication/required-actions/{way}"), "enabled": True})
    print("the realm is there, and the first account is gone")
