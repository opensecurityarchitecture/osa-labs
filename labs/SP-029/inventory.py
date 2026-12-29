"""Writes the inventory of computers from their certificates: whose each one is, the certificate's number, and the public key that signs its reports."""

import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, sys.argv[1])
from keycloak import public  # noqa: E402

managed, out = Path(sys.argv[2]), Path(sys.argv[3])


def openssl(*words):
    return subprocess.run(["openssl", *words], capture_output=True, text=True, check=True).stdout


out.write_text(json.dumps({f"{one.name}.devices.osa.test": {
    "owner": one.name, "serial": openssl("x509", "-in", str(one / "device.pem"), "-noout", "-serial").strip().removeprefix("serial="),
    "key": public(openssl("x509", "-in", str(one / "device.pem"), "-noout", "-pubkey"))} for one in sorted(managed.iterdir())}, indent=1))
Path(sys.argv[5]).write_text(json.dumps(public(openssl("ec", "-in", sys.argv[4], "-pubout"))))
