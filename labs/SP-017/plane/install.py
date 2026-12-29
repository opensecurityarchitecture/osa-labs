#!/usr/bin/env python3
"""install <package>     fetch it from the update server, and install it when the trusted key has signed it"""

import ssl
import sys
import urllib.error
import urllib.request

from common import signed

if len(sys.argv) != 2:
    sys.exit(__doc__)
name, server = sys.argv[1], "https://updates.osa.test:8443/"
context = ssl.create_default_context(cafile="/lab/ca.pem")


def fetch(file):
    with urllib.request.urlopen(server + file, context=context, timeout=5) as answer:
        return answer.read()


try:
    package = fetch(name)
except (urllib.error.URLError, OSError) as error:
    sys.exit(f"no answer from the update server for {name}: {getattr(error, 'reason', error)}")
try:
    signature = fetch(f"{name}.sig").decode()
except urllib.error.HTTPError:
    signature = ""
if not signed(package, signature, "/lab/updates.pub"):
    sys.exit(f"{name} isn't installed: the trusted key hasn't signed it")
print(f"{name} is installed: {package.decode().strip()}")
