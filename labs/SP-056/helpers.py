"""Small jobs for up.sh: the list of approved code, the clean room's names, the store's two accounts, and the wait for the first copy."""

import hashlib
import json
import re
import secrets
import sys
import time
from pathlib import Path

NEW = {"login": "clean-login", "sign-in-server": "clean-sign-in", "leave": "clean-leave", "expenses": "clean-expenses", "sign-in-db": "clean-db"}


def approve(code, out):
    """In real life this list comes from the release of the code, with a signature. See SP-058."""
    Path(out).write_text(json.dumps({p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(Path(code).iterdir())}, indent=1))


def hosts(company, room):
    text = Path(company).read_text()
    at = {m[2]: m[1] for m in re.finditer(r"^(\S+)\s+(\S+)", text, re.M)}
    lines = [line for line in text.splitlines() if not {f"{n}.osa.test" for n in NEW} & set(line.split()[1:])]
    Path(room).write_text("\n".join(lines + [f"{at[f'{clean}.osa.test']} {name}.osa.test" for name, clean in NEW.items()]) + "\n")


def accounts(folder):
    at, keys = Path(folder), {who: secrets.token_hex(24) for who in ("keeper", "writer")}
    (at / "keeper.env").write_text(f"ROOT_ACCESS_KEY=keeper\nROOT_SECRET_KEY={keys['keeper']}\n")
    (at / "writer.env").write_text(f"WRITER_KEY={keys['writer']}\n")
    (at / "accounts.json").write_text(json.dumps(keys))


def copied(file):
    for _ in range(160):
        if Path(file).exists() and any(name.startswith("snapshots/") for name in json.loads(Path(file).read_text())):
            return
        time.sleep(0.5)
    sys.exit("the vault has no copy yet: docker logs osa-sp-056-vault-1")


if __name__ == "__main__":
    {"approve": approve, "hosts": hosts, "accounts": accounts, "copied": copied}[sys.argv[1]](*sys.argv[2:])
