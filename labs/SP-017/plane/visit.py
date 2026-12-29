#!/usr/bin/env python3
"""ledger             opens the ledger in the browser's place, and shows the page as text
ledger sign-in     signs in with your password, and shows the entries"""

import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

if sys.argv[1:] not in ([], ["sign-in"]):
    sys.exit(__doc__)
form = urllib.parse.urlencode({"who": "ana", "password": Path("/password").read_text().strip()}).encode() if sys.argv[1:] else None
try:
    with urllib.request.urlopen("https://ledger.osa.test:8443/", form, context=ssl.create_default_context(cafile="/lab/ca.pem"), timeout=10) as answer:
        page = answer.read().decode()
except urllib.error.HTTPError as error:
    page = error.read().decode()
except OSError as error:
    sys.exit(f"no answer: {getattr(error, 'reason', error)}")
print(re.sub(r"\n\s*\n+", "\n", re.sub(r"<[^>]+>", "\n", page)).strip())
