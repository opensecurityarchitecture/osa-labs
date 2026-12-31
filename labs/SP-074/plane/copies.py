"""
Earlier copies of the bookings, in a store under other administrators. A copy to the standby follows every change, a wrong one included.
These don't: a full copy each day and every change since, each locked, so the bookings can be brought back as they were at any second.
"""

import json
import os
import shutil
import subprocess
import threading
import time
from pathlib import Path

import psycopg

from common import No, Records, load, serve, stamp
from s3 import Archive

WORK, WAL, KEEP_DAYS = Path("/work"), Path("/work/wal"), 7
TLS = "sslmode=verify-full sslrootcert=/lab/sites-ca.pem sslcert=/keys/me.pem sslkey=/keys/me-key.pem user=keeper connect_timeout=3 keepalives_idle=3 keepalives_interval=1 keepalives_count=3 tcp_user_timeout=6000"   # a site that is cut off sends no goodbye. Without a limit the watch below would wait for its answer for hours
HOSTS = "bookings-db-north-a.osa.test,bookings-db-north-b.osa.test,bookings-db-south.osa.test"
LIVE = f"host={HOSTS} target_session_attrs=read-write {TLS}"
store, records, lock = Archive("writer", os.environ["WRITER_KEY"], "/lab/trust.pem"), Records("copies"), threading.Lock()
sent, full_due = set(), threading.Event()


def put(name, data):
    code, text, _ = store.call("PUT", f"/bookings/{name}", body=data)
    if code != 200:
        raise OSError(f"the store answered {code} {text[:100]}")


def send_changes():
    """Each finished piece of the log of changes goes to the store once. The newest stays here, since the next one is counted from it."""
    done = [f for f in sorted(WAL.iterdir()) if not f.name.endswith((".partial", ".tmp"))]
    for file in done:
        if file.name not in sent:
            put(f"changes/{file.name}", file.read_bytes())
            sent.add(file.name)
    for file in done[:-1]:
        if len(file.name) == 24:
            file.unlink()


def begin_again():
    """A leader that failed had sent changes here that no other database has. The new leader can't go on from them, so they are kept apart, and the log goes on from the place that the new leader holds for us."""
    with lock:
        send_changes()
        ahead = max((f for f in WAL.glob("*.partial")), default=None)
        if ahead:
            put(f"kept/{ahead.name}", ahead.read_bytes())
        for file in WAL.iterdir():
            file.unlink()
        full_due.set()   # so that a restore to a later time doesn't lean on this seam
    records.tell("the log of changes goes on from the new leader", kept=ahead.name if ahead else "nothing")


def start_over():
    """A leader that was copied afresh from another site never had the piece that we need next, and the place it holds for us lies before its own first piece. So the place is given up, Patroni makes a new one, and a full copy follows.
    What was written in between is in no copy, and somebody has to know that."""
    last = max((f.stat().st_mtime for f in WAL.iterdir()), default=None)
    with lock, psycopg.connect(f"{LIVE} dbname=bookings", autocommit=True) as db:
        send_changes()
        for file in WAL.glob("*.partial"):
            put(f"kept/{file.name}", file.read_bytes())
        db.execute("select pg_drop_replication_slot(slot_name) from pg_replication_slots where slot_name = 'copies'")
        for file in WAL.iterdir():
            file.unlink()
        full_due.set()
    records.tell("a piece of the log of changes is gone, so the copies begin again with a full one", alert=True, nothing_since=stamp(last) if last else "unknown")


def receive():
    """PostgreSQL's own program follows the leader, wherever it is, and starts again after a move."""
    said = None
    while True:
        out = subprocess.run(["pg_receivewal", "-D", str(WAL), "-S", "copies", "--no-password", "-d", f"{LIVE} dbname=replication", "-s", "5", "--no-loop"], capture_output=True, text=True)
        whole = out.stderr.strip()
        why = whole[-200:]
        if why != said:
            said = why
            print("the log of changes stopped:", why, flush=True)
        try:
            if any(words in whole for words in ("has already been removed", "invalidated", "can no longer")) or "TIMELINE_HISTORY" in whole and "No such file" in whole:
                start_over()
            elif "START_REPLICATION" in whole and "is active" not in whole and "does not exist" not in whole:   # the leader was reached and has nothing after the piece we hold. With an empty reason, the old lease ended exactly there
                begin_again()   # a place that doesn't exist comes back by itself, since Patroni makes it. Then the leader says whether it still has our next piece
        except (OSError, psycopg.Error) as error:
            print("waits:", str(error)[:160], flush=True)
        time.sleep(2)


def arrives():
    """Whether somebody takes the leader's changes for the vault. The leader knows, so it's asked twice: a receiver that is refused comes back every two seconds as somebody new, and is there for a moment each time."""
    try:
        with psycopg.connect(f"{LIVE} dbname=bookings", autocommit=True) as db:
            who = [db.execute("select max(active_pid), pg_sleep(%s) from pg_replication_slots where slot_name = 'copies' and active", (wait,)).fetchone()[0] for wait in (1, 0)]
            return who[0] is not None and who[0] == who[1]
    except psycopg.Error:
        return False   # no leader, or none that lets this program in. Either way nothing arrives


def watch():
    """Copies that stop without a word are found on the day they are needed."""
    since, told = None, 0
    while True:
        time.sleep(10)
        if arrives():
            since, told = None, 0   # the next silence is a new one, and Omar hears of it
            continue
        since = since or time.time()
        if time.time() - since > 45 and time.time() - told > 300:
            told = time.time()
            records.tell("the changes to the bookings don't reach the vault", alert=True, since=stamp(since))


def full_copy():
    name = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    folder = WORK / "full"
    shutil.rmtree(folder, ignore_errors=True)
    out = subprocess.run(["pg_basebackup", "-D", str(folder), "-F", "t", "-z", "-X", "none", "-c", "fast", "--no-password", "--no-manifest", "-d", LIVE], capture_output=True, text=True)
    if out.returncode:
        raise OSError(out.stderr[-200:])
    put(f"full/{name}.tar.gz", (folder / "base.tar.gz").read_bytes())
    shutil.rmtree(folder)
    records.tell("a full copy is in the store", copy=name, kept_for=f"{KEEP_DAYS} days")
    return name


def work():
    last_full, told = 0, 0
    while True:
        try:
            with lock:
                if not last_full and not any(WAL.iterdir()):
                    raise OSError("the log of changes hasn't begun")   # a full copy is worth nothing without the changes that follow it
                if time.time() - last_full > 24 * 3600 or full_due.is_set() and any(WAL.iterdir()):
                    full_copy()
                    full_due.clear()
                    last_full = time.time()
                    print("a full copy is in the store", flush=True)
                send_changes()
        except (OSError, psycopg.Error) as error:
            print("waits:", str(error)[:160], flush=True)
            if last_full and time.time() - told > 300:
                told = time.time()
                records.tell("an earlier copy couldn't be stored", alert=True, why=str(error)[:120])
        time.sleep(2)


def restore(ask):
    """Brings back one table that is gone, as it was at that second. It never writes over a table that is there."""
    if ask.person != "mei":
        raise No(403, "Mei restores")
    table, at = str(ask.body["table"]), str(ask.body["at"])
    if table not in ("bookings", "customers", "example"):
        raise No(400, "no such table")
    begun = time.time()
    with psycopg.connect(f"{LIVE} dbname=bookings", autocommit=True) as db:
        if db.execute("select to_regclass(%s)", (f"public.{table}",)).fetchone()[0]:
            raise No(409, f"{table} is there. Nothing was changed")
        db.execute("select pg_switch_wal()")   # so that the last changes reach the store too
        moment = db.execute("select %s::timestamptz", (at,)).fetchone()[0]
        db.execute("select pg_logical_emit_message(true, 'copies', 'after')")   # a change later than that moment, so a restore knows where to stop
        db.execute("select pg_switch_wal()")
    time.sleep(4)
    with lock:
        send_changes()
        folder, changes = WORK / "restore", WORK / "restore-changes"
        for one in (folder, changes):
            shutil.rmtree(one, ignore_errors=True)
            one.mkdir(mode=0o700)
        fulls = [n for n in store.names(prefix="full/") if n[5:21] <= time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(moment.timestamp()))]
        if not fulls:
            raise No(404, "there's no full copy from before that time")
        archive = WORK / "base.tar.gz"
        archive.write_bytes(store.call("GET", f"/bookings/{max(fulls)}")[1])
        subprocess.run(["tar", "-xzf", str(archive), "-C", str(folder)], check=True)
        for name in store.names(prefix="changes/"):
            (changes / name[8:]).write_bytes(store.call("GET", f"/bookings/{name}")[1])
    for old in ("standby.signal", "postgresql.auto.conf", "patroni.dynamic.json"):
        (folder / old).unlink(missing_ok=True)
    (folder / "recovery.signal").touch()
    (folder / "own.conf").write_text("\n".join((
        "listen_addresses = ''", "unix_socket_directories = '/tmp'", "port = 5599", "ssl = off", "max_connections = 60", "wal_log_hints = on", "shared_buffers = 32MB", f"hba_file = '{folder}/own_hba.conf'",
        f"restore_command = 'cp {changes}/%f %p'", f"recovery_target_time = '{moment.isoformat()}'", "recovery_target_action = promote", "")))
    (folder / "own_hba.conf").write_text("local all all trust\n")
    server = subprocess.Popen(["postgres", "-D", str(folder), "-c", f"config_file={folder}/own.conf"], stdout=open(WORK / "restore.log", "w"), stderr=subprocess.STDOUT)
    try:
        for _ in range(120):
            ask_it = subprocess.run(["psql", "-h", "/tmp", "-p", "5599", "-U", "postgres", "-Atc", "select pg_is_in_recovery()", "bookings"], capture_output=True, text=True).stdout.strip()
            if ask_it == "f" or server.poll() is not None:
                break
            time.sleep(0.5)
        if ask_it != "f":
            raise No(500, "the copy didn't open: " + (WORK / "restore.log").read_text()[-300:])
        dump = subprocess.run(["pg_dump", "-h", "/tmp", "-p", "5599", "-U", "postgres", "-t", f"public.{table}", "bookings"], capture_output=True, check=True).stdout
    finally:
        server.terminate()
        server.wait(30)
    done = subprocess.run(["psql", "-q", "-v", "ON_ERROR_STOP=1", "--single-transaction", f"{LIVE} dbname=bookings"], input=dump, capture_output=True)
    if done.returncode:
        raise No(500, "the table couldn't be put back: " + done.stderr.decode()[-200:])
    with psycopg.connect(f"{LIVE} dbname=bookings", autocommit=True) as db:
        rows = db.execute(f"select count(*) from {table}").fetchone()[0]
    for one in (folder, changes):
        shutil.rmtree(one, ignore_errors=True)
    records.tell("a table was brought back", table=table, at=at, rows=rows, who=ask.person)
    return {"brought back": table, "as it was at": at, "rows": rows, "seconds": round(time.time() - begun)}


def listing(ask):
    names = store.names(prefix="full/")
    return {"full copies": [n[5:-7] for n in names][-5:], "pieces of the log of changes": len(store.names(prefix="changes/")), "changes arrive": arrives(), "locked for": f"{KEEP_DAYS} days", "now": stamp()}


def answer(ask):
    if ask.person not in ("mei", "ines", "omar", "noor"):
        raise No(403, "for the people who run the service")
    return {("GET", "/copies"): listing, ("POST", "/restore"): restore}[ask.method, ask.path](ask)


if __name__ == "__main__":
    os.umask(0o077)
    WAL.mkdir(exist_ok=True)
    threading.Thread(target=receive, daemon=True).start()
    threading.Thread(target=work, daemon=True).start()
    threading.Thread(target=watch, daemon=True).start()
    print("the earlier copies are kept", flush=True)
    serve(answer)
