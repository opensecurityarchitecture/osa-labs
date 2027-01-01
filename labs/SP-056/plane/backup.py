"""
The backup server of production. It reads every service on its list, writes down what it got with a sum for each file, and keeps the result in an encrypted repository.
It stands in production, so an attacker who has production has this server too, with its repository and its key. That is why there is a vault.
"""

import io
import json
import shutil
import tarfile
import threading
import time
from pathlib import Path

from common import No, load, stamp
from recovery import call, command, fetch, serve, sums

REPO, WORK, LIST = Path("/data/repository"), Path("/data/work"), json.loads(Path("/settings/services.json").read_text())
RESTIC = {"RESTIC_REPOSITORY": str(REPO), "RESTIC_PASSWORD_FILE": "/keys/repository.key", "RESTIC_CACHE_DIR": "/tmp/cache"}
one = threading.Lock()
PARTS = ("config", "data", "index", "keys", "snapshots")   # locks come and go, and are nobody else's business


def back_up(why, only=None):
    """One full copy. A service that doesn't answer keeps its last copy, and the catalogue shows how old that is."""
    with one:
        old, catalogue, missed, silent = load("/data/catalogue.json", {"services": {}}), {"services": {}}, {}, set()
        for name, about in LIST.items():
            folder = WORK / "copy" / name
            try:
                if about["agent"] in silent:
                    raise OSError(f"{about['agent']} doesn't answer")
                data = fetch(f"https://{about['agent']}.osa.test:8443/service/{name}", timeout=30)
                shutil.rmtree(folder, ignore_errors=True)
                folder.mkdir(parents=True)
                with tarfile.open(fileobj=io.BytesIO(data)) as tar:
                    tar.extractall(folder, filter="data")
                catalogue["services"][name] = {"kind": about["kind"], "taken": stamp(), "rpo_minutes": about["rpo_minutes"], "files": sums(folder)}
            except (No, OSError) as error:
                missed[name] = str(error)[:120]
                silent |= {about["agent"]} if isinstance(error, OSError) else set()   # one that doesn't answer isn't asked again for each service
                if name in old["services"]:
                    catalogue["services"][name] = old["services"][name]
        catalogue |= {"made": stamp(), "why": why, "missed": missed}
        if missed and not catalogue["services"]:
            raise No(503, f"no agent answers: {sorted(missed)}")
        (WORK / "copy" / "catalogue.json").write_text(json.dumps(catalogue, indent=1, sort_keys=True))
        if not (REPO / "config").exists():
            command("restic", "init", "-q", env=RESTIC)
        got = json.loads(command("restic", "backup", "--json", "--host", "production", "--tag", "whole", ".", env=RESTIC, cwd=WORK / "copy").strip().splitlines()[-1])
        Path("/data/catalogue.json").write_text(json.dumps(catalogue, indent=1))
        print(f"a full copy is kept: {got['snapshot_id'][:8]}, {got['total_files_processed']} files", flush=True)
        return {"snapshot": got["snapshot_id"], "files": got["total_files_processed"], "new bytes": got["data_added"], "missed": missed}


def forever():
    while True:
        plan = load("/settings/times.json", {})
        last = max((p.stat().st_mtime for p in (REPO / "snapshots").glob("*")), default=0) if REPO.exists() else 0
        if plan.get("jobs", "on") == "on" and time.time() - last > plan["every_minutes"] * 60:
            try:
                back_up("by the clock")
            except (No, OSError, KeyError) as error:
                print("the backup failed:", str(error)[:300], flush=True)
        time.sleep(5)


def answer(ask):
    if ask.program == "backup-vault":
        if ask.path == "/files":
            return {str(p.relative_to(REPO)): p.stat().st_size for part in PARTS for p in ([REPO / part] if part == "config" else (REPO / part).rglob("*")) if p.is_file() and not p.name.endswith("-tmp")} if REPO.exists() else {}
        if ask.path.startswith("/file/"):
            file = (REPO / ask.path.removeprefix("/file/")).resolve()
            if REPO.resolve() not in file.parents or not file.is_file():
                raise No(404, "no such file")
            return file.read_bytes()
    if ask.person == "mei":
        if (ask.method, ask.path) == ("POST", "/now"):
            return back_up("asked for by mei")
        if ask.path == "/catalogue":
            return load("/data/catalogue.json", {})
        if ask.path == "/list":   # what each agent says it can read, beside what the list has. A service that nobody copies shows here
            there = {s for agent in sorted({a["agent"] for a in LIST.values()}) for s in call(f"https://{agent}.osa.test:8443/services")}
            return {"on the list": sorted(LIST), "in production": sorted(there), "copied by nobody": sorted(there - set(LIST))}
    raise No(403, "the vault fetches files here, and Mei runs a backup")


if __name__ == "__main__":
    WORK.mkdir(parents=True, exist_ok=True)
    threading.Thread(target=forever, daemon=True).start()
    print("the backup server is ready", flush=True)
    serve(answer)
