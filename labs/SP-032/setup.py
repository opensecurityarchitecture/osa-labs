"""
What this lab adds to the realm by the setup's own hand, once: the check of the device, the two emergency accounts, and the program that keeps everything else as
it was approved. It uses the functions of SP-010's setup.
"""

import hashlib
import secrets
import sys
import urllib.parse
from pathlib import Path

sys.path[:0] = ["/first", "/"]
from device import Browser, Keys, Stopped  # noqa: E402
from keycloak import LOGIN, REALM, plainly  # noqa: E402
from setup import client, client_id, flow, me  # noqa: E402

BACK = "https://people.osa.test:8443/signed-in"
KEY, SECOND, DEVICE = "webauthn-authenticator-passwordless", "webauthn-authenticator", "auth-x509-client-username-form"
OURS = {"x509-cert-auth.mapping-source-selection": "Subject's Common Name", "x509-cert-auth.mapper-selection": "Username or Email", "x509-cert-auth.confirmation-page-disallowed": "true",
        "x509-cert-auth.timestamp-validation-enabled": "true", "x509-cert-auth.revalidate-certificate-enabled": "true", "x509-cert-auth.casubjectdn": "CN=managed devices,O=OSA labs", "x509-cert-auth.extendedkeyusage": "1.3.6.1.5.5.7.3.2"}


def flows():
    """People prove who they are once, with a passkey. Their device is checked each time an application opens."""
    flow("managed device", [("managed device who", "REQUIRED", [("auth-cookie", "ALTERNATIVE", None), ("managed device a passkey", "ALTERNATIVE", [(KEY, "REQUIRED", {"default.reference.value": "hwk", "default.reference.maxAge": "36000"})])]),
                            ("managed device from where", "REQUIRED", [(DEVICE, "REQUIRED", OURS)])])
    flow("emergency", [(KEY, "REQUIRED", None), (SECOND, "REQUIRED", None)])   # two keys from the safe, and nothing that another service has to answer
    return {f["alias"]: f["id"] for f in me.admin("/authentication/flows")}


def emergency(ids):
    """Two accounts for the day when the partner's service, the device check or the approved settings stand in the way."""
    own = client_id("realm-management")
    everything = me.admin(f"/clients/{own}/roles/realm-admin")
    me.admin("/groups", "POST", {"name": "emergency"}, fine=(409,))
    group = next(g["id"] for g in me.admin("/groups?exact=true&search=emergency") if g["name"] == "emergency")
    me.admin(f"/groups/{group}/role-mappings/clients/{own}", "POST", [everything])
    tool = client("emergency-tool", redirectUris=["http://127.0.0.1/done"], authenticationFlowBindingOverrides={"browser": ids["emergency"]})
    me.may_administer(tool)
    me.admin(f"/clients/{tool}/scope-mappings/clients/{own}", "POST", [everything])
    for who in ("emergency-1", "emergency-2"):
        there = me.admin(f"/users?exact=true&username={who}")
        ident = there[0]["id"] if there else me.admin("/users", "POST", {
            "username": who, "enabled": True, "firstName": "Emergency", "lastName": who[-1], "email": f"{who}@osa.test",
            "attributes": {"kind": ["emergency"], "source": ["the safe"], "owner": ["noor"], "basis": ["none needed, it is nobody's account"]}})["made"]
        me.admin(f"/users/{ident}/groups/{group}", "PUT")
        keys(who, ident)


def keys(who, ident):
    """Two keys for one account, which then go into the safe. The password that makes them exists for a few seconds, in this program alone."""
    folder = Path("/safe") / who
    folder.mkdir(mode=0o700, exist_ok=True)
    if len(list(folder.glob("*.json"))) >= 2:
        return
    code, verifier = secrets.token_urlsafe(24), secrets.token_urlsafe(48)
    me.admin(f"/users/{ident}/reset-password", "PUT", {"type": "password", "temporary": False, "value": code})
    me.admin(f"/users/{ident}", "PUT", {**me.admin(f"/users/{ident}"), "requiredActions": ["webauthn-register-passwordless", "webauthn-register"]})
    browser = Browser(keys=Keys(folder), until=BACK)
    ask = {"client_id": "enrol", "response_type": "code", "scope": "openid", "redirect_uri": BACK, "state": "x", "nonce": secrets.token_hex(8), "code_challenge_method": "S256",
           "code_challenge": plainly(hashlib.sha256(verifier.encode()).digest())}
    try:
        browser.keys.clear()
        browser.visit(f"{LOGIN}/realms/{REALM}/protocol/openid-connect/auth?{urllib.parse.urlencode(ask)}", name=who, code=code)
    except Stopped as no:
        sys.exit(f"{who} got no keys: {no}")
    finally:
        for held in me.admin(f"/users/{ident}/credentials"):
            if held["type"] == "password":
                me.admin(f"/users/{ident}/credentials/{held['id']}", "DELETE")
        me.admin(f"/users/{ident}/logout", "POST")
    print(f"the keys of {who} are in the safe")


if __name__ == "__main__":
    emergency(flows())
    client("signin-config", key="signin-config", manage=("realm-admin",))
    print("the sign-in service checks devices, and one program keeps its settings")
