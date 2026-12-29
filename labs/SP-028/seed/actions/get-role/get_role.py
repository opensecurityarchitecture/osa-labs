import json
import os
import ssl
import sys
import urllib.error
import urllib.request

TOKENS, PRODUCTION = "https://tokens.osa.test:8443/", "https://production.osa.test:8443/"
trust = ssl.create_default_context(cafile="/etc/ssl/certs/ca-certificates.crt")


def ask(url, body):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=json.dumps(body).encode()), context=trust, timeout=20) as answer:
            return json.loads(answer.read())
    except urllib.error.HTTPError as error:
        sys.exit("refused: " + json.loads(error.read())["why"])


statement = ask(TOKENS, {"repository": os.environ["REPOSITORY"], "audience": "production", "token": os.environ["ACTIONS_RUNTIME_TOKEN"]})["statement"]
session = ask(PRODUCTION + "session", {"role": os.environ["ROLE"], "statement": statement})["session"]
print(f"::add-mask::{session}")
with open(os.environ["GITHUB_ENV"], "a") as env:
    env.write(f"PRODUCTION_SESSION={session}\n")
print("signed in to production as", os.environ["ROLE"])
