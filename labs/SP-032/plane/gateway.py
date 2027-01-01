"""
The gateway in front of an application that is too old to sign people in by itself. People sign in here under the same rules as everywhere else. The gateway
then tells the old application who it is, in a statement that it signs for one call, over a connection that only the gateway can make.
"""

import json
import secrets
import ssl
import urllib.error
import urllib.request

from common import No, PAIR, keep_fresh, note, serve
from keycloak import signed
from oidc import SignIn, now

LOG, OLD = "/evidence/gateway.jsonl", "https://payroll-old.osa.test:8443"
door = SignIn("payroll", "https://legacy-gateway.osa.test:8443", (), LOG)


def pass_on(call, who):
    said = signed({"iss": "legacy-gateway", "aud": "payroll-old", "sub": who, "for": f"{call.method} {call.path}", "jti": secrets.token_hex(16), "iat": now(), "exp": now() + 20}, "/keys/pass-on.pem")
    context = ssl.create_default_context(cafile="/lab/trust.pem")
    context.load_cert_chain(*PAIR)
    request = urllib.request.Request(OLD + call.path, method=call.method, data=json.dumps(call.body).encode() if call.method == "POST" else None, headers={"X-Signed-In": said, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, context=context, timeout=15) as got:
            return json.loads(got.read())
    except urllib.error.HTTPError as error:
        raise No(error.code, "the old application said: " + error.read().decode(errors="replace")[:200]) from None


def answer(call):
    if call.path == "/signed-in":
        return door.finish(call)
    if call.path == "/sign-out" and call.method == "POST":
        return door.sign_out(call)
    session = door.session(call)
    if not session:
        if call.method == "GET":
            return door.begin(call)
        raise No(401, "sign in first")
    note(LOG, app="payroll", who=session["who"], asked=f"{call.method} {call.path}", source=call.address)
    return pass_on(call, session["who"])


if __name__ == "__main__":
    keep_fresh()
    print("legacy-gateway is ready", flush=True)
    serve(answer, callers="/lab/identity-root.pem", known=None, forms=True)
