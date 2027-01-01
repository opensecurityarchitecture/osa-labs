"""An agent beside the systems of production. It reads, and it changes nothing: the directory with an account that may only read, the applications from folders that it can't write to."""

import io
import json
import os
import tarfile
from pathlib import Path

from common import No
from recovery import command, serve

HOLDS = json.loads(os.environ["HOLDS"])   # which services this agent reads, and from where
DATABASE = "host=sign-in-db.osa.test dbname=keycloak user=backup sslmode=verify-full sslrootcert=/lab/ca.pem sslcert=/keys/db.pem sslkey=/keys/db-key.pem connect_timeout=5"


def packed(parts):
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tar:
        for name, data in parts:
            about = tarfile.TarInfo(name)
            about.size = len(data)
            tar.addfile(about, io.BytesIO(data))
    return out.getvalue()


def answer(call):
    if call.program != "backup-server":
        raise No(403, "only the backup server reads here")
    if call.path == "/services":
        return sorted(HOLDS)
    service = call.path.removeprefix("/service/")
    if service not in HOLDS:
        raise No(404, "this agent has no such service")
    if HOLDS[service] == "database":   # one moment of the whole database, while people go on signing in
        return packed([("directory.sql", command("pg_dump", "--no-owner", "--no-privileges", DATABASE).encode())])
    return packed([(f"{at.strip('/').replace('/', '-')}/{p.relative_to(at)}" if len(HOLDS[service]) > 1 else str(p.relative_to(at)), p.read_bytes()) for at in HOLDS[service] for p in sorted(Path(at).rglob("*")) if p.is_file() and p.suffix != ".new"])


print("the agent is ready", flush=True)
serve(answer)
