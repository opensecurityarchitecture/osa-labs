"""Compares production with this repository (plan), or makes it so (apply). The role that the job got decides which of the two it may do."""

import json
import os
import ssl
import sys
import urllib.error
import urllib.request

URL = "https://production.osa.test:8443/"
trust = ssl.create_default_context(cafile="/etc/ssl/certs/ca-certificates.crt")


def ask(path, body=None):
    request = urllib.request.Request(URL + path, data=json.dumps(body).encode() if body is not None else None, headers={"Authorization": "Bearer " + os.environ["PRODUCTION_SESSION"]})
    try:
        with urllib.request.urlopen(request, context=trust, timeout=60) as answer:
            return json.loads(answer.read())
    except urllib.error.HTTPError as error:
        sys.exit("refused: " + json.loads(error.read())["why"])


want, version, now = json.load(open("settings.json")), json.load(open("release.json"))["version"], ask("")
hand = now.get("by_hand", {})   # who set it at the console, and when. So the same change made twice is two cases
apart = [f"{name}: {json.dumps(now['settings'].get(name))} in production, {json.dumps(want.get(name))} in the code" + (f", set by hand by {hand[name]}" if name in hand else "") for name in sorted(set(want) | set(now["settings"])) if now["settings"].get(name) != want.get(name)]
runs = (now["release"] or {}).get("release")
if runs != version:
    apart.append(f"release: {runs} in production, {version} in the code")
print("\n".join(apart) or "production is as written")
if sys.argv[1] == "plan":
    sys.exit(3 if apart else 0)
ask("settings", {"settings": want})
if version and runs != version:
    print("runs release", ask("release", {"version": version})["release"])
