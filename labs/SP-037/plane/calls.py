"""The services of SP-037's access platform, and how its programs call them: with an identity for one session, a key for one session, and an open line to the recordings."""

import http.client
import json
import ssl
import subprocess
from pathlib import Path

from common import PAIR, No, fetch, program_call

ACCESS, RECORDINGS, KEYS = "https://access.osa.test:8443/", "https://recordings.osa.test:8443/", "https://keys.osa.test:8200/v1/"


def identity(folder):
    """This program's certificate for one session, from the agent on this machine."""
    if not fetch(folder):
        raise OSError("no identity")
    return f"{folder}/svid.0.pem", f"{folder}/svid.0.key"


def ask(url, body=None, headers=None, pair=PAIR):
    return program_call(url, "GET" if body is None else "POST", body, headers, pair=pair, wait=10)


class Line:
    """One open connection to the recording store. Each piece is answered before the next one goes."""

    def __init__(self, pair, name):
        context = ssl.create_default_context(cafile="/lab/trust.pem")
        context.load_cert_chain(*pair)
        self.wire, self.name = http.client.HTTPSConnection("recordings.osa.test", 8443, context=context, timeout=3), name

    def send(self, what):
        self.wire.request("POST", f"/append/{self.name}", json.dumps(what).encode())
        answer = self.wire.getresponse()
        said = answer.read()
        if answer.status != 200:
            raise No(answer.status, said.decode(errors="replace")[:200])


def new_key(folder):
    """A key for one session, on P-384. It never leaves this folder, and the folder goes when the session ends."""
    subprocess.run(["ssh-keygen", "-q", "-t", "ecdsa", "-b", "384", "-N", "", "-C", "", "-f", f"{folder}/key"], check=True)
    return Path(folder, "key.pub").read_text().strip()
