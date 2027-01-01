"""What SP-056's programs share beside the common part: the recovery team's own authority, alerts that reach a phone without the company's sign-in, and the commands of its tools."""

import functools
import hashlib
import json
import os
import ssl
import subprocess
import urllib.parse
from pathlib import Path

import common
from common import No, note

ME, TRUST = ("/keys/me.pem", "/keys/me-key.pem"), "/lab/recovery-ca.pem"   # the authority isn't the company's


def fetch(url, method="GET", body=None, timeout=30, headers=None):
    """The answer as bytes, for a backup."""
    kind = {"Content-Type": "application/octet-stream"} if isinstance(body, bytes) else {}
    return common.program_call(url, method, body, {**kind, **(headers or {})}, raw=True, pair=ME, trust=TRUST, wait=timeout)


def call(url, method="GET", body=None, **more):
    return json.loads(fetch(url, method, body, **more) or b"{}")


class Call(common.Call):
    """A person of the recovery team has a plain name in the certificate, and a program has an address."""

    def __init__(self, *request):
        super().__init__(*request)
        self.path, name = urllib.parse.unquote(self.path), self.name or ""
        self.person, self.program = (None, name.removesuffix(".osa.test")) if name.endswith(".osa.test") else (name, None)


serve = functools.partial(common.serve, pair=ME, callers=TRUST, call=Call, largest=500_000_000, wait=120, oldest=ssl.TLSVersion.TLSv1_3)   # a whole backup comes in one request


def alert(kind, says, **about):
    """To the phones of the recovery team. This route has no part of the company in it: no sign-in, no mail and no chat."""
    print("alert:", kind, "|", says, flush=True)
    for phone in Path("/phones").iterdir():
        note(phone / "alerts.jsonl", alert=kind, says=says, **about)


def sums(folder):
    return {str(p.relative_to(folder)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(Path(folder).rglob("*")) if p.is_file()}


def command(*words, stdin=None, env=None, timeout=600, cwd=None):
    got = subprocess.run(words, input=stdin, capture_output=True, text=not isinstance(stdin, bytes), env={**os.environ, **(env or {})}, timeout=timeout, cwd=cwd)
    if got.returncode:
        said = got.stderr if isinstance(got.stderr, str) else got.stderr.decode(errors="replace")
        raise No(500, f"{words[0]} {words[1] if len(words) > 1 else ''}: {said.strip()[-300:]}")
    return got.stdout
