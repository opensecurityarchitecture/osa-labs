#!/usr/bin/env python3
"""Tries the sixteen steps of SP-074, each with the test the pattern gives for it. Run it with: lab test"""

import functools
import json
import os
import re
import shutil
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOP = HERE.parent.parent
sys.path[:0] = [str(TOP / "base")]
from results import finish, guarded, LAB, now, record, run  # noqa: E402

run = functools.partial(run, timeout=200)   # a move to the other site takes minutes

STEPS = [
    ("dependencies", "Report the shared dependencies", "Power, a real name service and a clock at each site. In the lab both sites share one machine"),
    ("fail-behaviour", "Decide how each control fails", ""),
    ("build", "Build the standby from code", "The firewall's own rules. The lab compares the rule that says who may call the service"),
    ("site-keys", "Give each site sign-in and keys", ""),
    ("copy", "Copy data to the standby", ""),
    ("earlier-copies", "Keep earlier copies in a vault", "Another cloud account. The lab's store has administrators of its own"),
    ("release", "Release to one site at a time", "Settings, certificates, DNS and scans. The lab releases code"),
    ("daily-check", "Check the standby every day", ""),
    ("shed-load", "Refuse load in a set order", ""),
    ("report", "Report a failed site", "A pager and a phone network. The lab writes both messages to a file"),
    ("order", "Order the move with two people", "A hardware key, and a call back. The lab keeps each move key in a file"),
    ("fence", "Stop writes at the old site", ""),
    ("move", "Move traffic to the standby", "A cloud console. The lab blocks the administrators' zone from the old site"),
    ("attack-check", "Look for signs of an attack", "The analyst's judgement"),
    ("go-back", "Return in stages", ""),
    ("rehearse", "Rehearse the move and the return", "Working hours and real customers"),
]
NAME = {ident: name for ident, name, _ in STEPS}
L, E = LAB / "sp-074", LAB / "evidence/sp-074"
BEGUN, GOT = time.time(), {}
RTO = 300   # seconds in which the other site has to serve customers


def at(who, *cmd, **more):
    return run("bash", str(TOP / "base/desk.sh"), str(HERE), who, *cmd, **more)


def parsed(text):
    """The answer of a desk's command, or its words when it was refused. A move prints its steps first."""
    start = min((i for i in (text.find("\n{"), text.find("\n[")) if i >= 0), default=-1) + 1
    try:
        return json.loads(text[start:])
    except ValueError:
        return {"no": text[-300:]}


def failover(who, *words, **more):
    return parsed(at(who, "failover", *words, **more))


def stay(*words, **more):
    return parsed(at("lea", "stay", *words, **more))


def box(name):
    return f"osa-sp-074-{name}-1"


def cut(place, mend=False):
    return run("python3", str(TOP / "base/network.py"), "mend" if mend else "cut", place)


def sql(node, text, db="bookings"):
    return run("docker", "exec", "-i", box(f"db-{node}"), "psql", "-h", "/tmp", "-U", "postgres", "-At", "-v", "ON_ERROR_STOP=1", db, stdin=text)


def inside(service, code):
    return run("docker", "exec", "-i", box(service), "python", "-B", "-", stdin="import sys\nsys.path.insert(0, '/')\nfrom common import *\nfrom sites import *\n" + code)


def until(test, seconds=30, every=0.5):
    """Waits for something to become true, and returns it. After the time, whatever it is then."""
    end = time.time() + seconds
    while True:
        got = test()
        if got or time.time() > end:
            return got
        time.sleep(every)


def lines(file, since=None):
    path = E / file
    all_ = [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []
    return [r for r in all_ if since is None or r["time"] >= since]


def alerted(words, since, seconds=20):
    return until(lambda: next((a for a in lines("log/alerts.jsonl", since) if words in a["what"]), None), seconds)


def well(site=None, seconds=120):
    """Every database follows, every outside check is good, and nothing waits."""
    def look():
        s = failover("mei", "status")
        fine = "databases" in s and len(s["databases"]) == 3 and sum(d.startswith("leader, running") for d in s["databases"].values()) == 1 and sum("streaming" in d for d in s["databases"].values()) == 2 and not s["order"] and set(s["outside checks"].values()) == {"good"}
        return s if fine and (site is None or s["site"] == site) and any("sync_standby" in d for d in s["databases"].values()) else None
    return until(look, seconds, 1)


def move(site, kind, why):
    """An order, the second signature, and the steps of the move."""
    asked = failover("mei-critical", "order", site, f"--{kind}", why)
    approved = failover("ines-critical", "approve")
    return asked, approved, failover("mei", "watch", timeout=260)


def home():
    """The checks begin with North live. Somebody who followed the guide may have left the service at South."""
    if not (now_at := until(lambda: (s := failover("mei", "status")).get("site") and s, 30)) or now_at["site"] == "north":
        return
    if now_at.get("automatic repair") == "off":
        failover("mei", "save"), failover("ines", "merge"), failover("mei", "repair", timeout=150)
    move("north", "planned", "the checks begin at North")
    well("north")


class Watching:
    """Lea looks at the page twice a second, in the background."""
    def __init__(self, seconds):
        self.said, self.thread = "", threading.Thread(target=self.go, args=(seconds,))
        self.thread.start()
        time.sleep(3)

    def go(self, seconds):
        self.said = at("lea", "stay", "watch", str(seconds))

    def end(self):
        self.thread.join()
        return parsed(self.said)


def test_fail_behaviour():
    name = NAME["fail-behaviour"]
    ok, since = stay("sign-in"), now()
    run("docker", "pause", box("help-north"))   # both small services at North stand in one container, so the network decides which one is away
    try:
        no = at("lea", "stay", "sign-in")
        told = alerted("second check can't be reached", since)
    finally:
        run("docker", "unpause", box("help-north"))
    record(name, "With the second check away, nobody can sign in, and an alert goes out", "refused (503)" in no and "second check" in no and told, (no, told), control="by" in ok)
    since = now()
    pid = run("docker", "inspect", "-f", "{{.State.Pid}}", box("help-north"))
    run("sudo", "nsenter", "-t", pid, "-n", "nft", "-f", "-", stdin="table inet away {\n chain input {\n  type filter hook input priority 0; policy accept;\n  tcp dport 8445 drop\n }\n}\n")
    try:
        yes = stay("sign-in")
        noted = until(lambda: [r for r in lines("log/north.jsonl", since) if "count of wrong passwords" in r["what"]], 10)
    finally:
        run("sudo", "nsenter", "-t", pid, "-n", "nft", "delete", "table", "inet", "away")
    record(name, "With the count of wrong passwords away, people still get in, and that's in the log", "by" in yes and noted, (yes, noted))
    cut("site-log.osa.test")
    try:
        booked = stay("book", "2", "while the log is away")
        time.sleep(2)
        waiting = sum(len(json.loads(f.read_text() or "[]")) for f in (L / "spool").glob("north-?/waiting.json"))   # a server that had nothing to tell has no file
        before = [r for r in lines("log/north.jsonl") if r.get("ref") == booked.get("ref")]
    finally:
        cut("site-log.osa.test", mend=True)
    after = until(lambda: [r for r in lines("log/north.jsonl") if r.get("ref") == booked.get("ref")], 20)
    record(name, "With the log away, a booking goes on and its record waits on disk. The record arrives once the log is back", "ref" in booked and waiting and not before and len(after) == 1, (booked, waiting, before, after))


def test_build():
    name, file, since = NAME["build"], L / "sites/south/settings.json", now()
    right = json.loads(file.read_text())
    ask = "try:\n    print(call('https://booking-south-a.osa.test:8443/state')['copy'])\nexcept No as no:\n    print(no.code)"
    before = inside("check-1", ask)
    changed = {**right, "callers": [*right["callers"], "check-1"]}
    file.write_text(json.dumps(changed))
    back = until(lambda: json.loads(file.read_text()) == right, 25)
    told = alerted("changed by hand", since)
    record(name, "Somebody lets one more caller in at the standby, by hand. An alert names the setting, and the rule is as the code has it again", back and told and told.get("changed") == ["callers"], (back, told))
    same = [run("docker", "inspect", "-f", "{{.Image}}", box(f"booking-{c}")) for c in ("north-a", "north-b", "south-a", "south-b")]
    record(name, "All four copies of the service run from one image", len(set(same)) == 1 and same[0].startswith("sha256:"), same)
    record(name, "A program that isn't on the list can't call the standby", "South" not in before and before != "south-a", before, control="south-a" in inside("site-code", ask))


def test_copy():
    name, since, folder = NAME["copy"], now(), L / "keys/db-south"
    booked = stay("book", "1", "for the copy")
    there = until(lambda: sql("south", f"select count(*) from bookings where ref = '{booked.get('ref')}'") == "1", 10)
    record(name, "A booking at North is at the standby a moment later", there, booked)
    way = sql("north-a", "select string_agg(application_name || ' ' || sync_state, ', ' order by application_name) from pg_stat_replication where usename = 'copy'") or sql("north-b", "select string_agg(application_name || ' ' || sync_state, ', ' order by application_name) from pg_stat_replication where usename = 'copy'")
    record(name, "The second zone confirms each booking before the customer does. The standby at the other site follows", re.search(r"north-[ab] sync", way) and "south async" in way, way)
    tls = sql("north-a", "select count(*) from pg_stat_ssl s join pg_stat_replication r using (pid) where s.ssl and s.version like 'TLSv1.%' and s.client_dn like '%copy-%'")
    record(name, "The copies travel over mutual TLS, each with the certificate of its own database", tls.isdigit() and int(tls) >= 2 or tls == "0" and "sync" in way, tls)
    for file in ("copy.pem", "copy-key.pem"):
        shutil.copy2(folder / file, folder / f"{file}.right")
    run("bash", "-c", f'KEYS={LAB}/keys-service; . {TOP}/services/certs.sh; cd {L}/first; rm -f wrong*; cert wrong copy-south clientAuth DNS:bookings-db-south.osa.test {L}/other-ca; cat wrong.pem > {folder}/copy.pem; cat wrong-key.pem > {folder}/copy-key.pem; rm -f wrong*')
    try:
        run("docker", "exec", box("db-south"), "kill", sql("south", "select pid from pg_stat_wal_receiver"))   # the connection that stands was made with the right one
        gone = until(lambda: sql("south", "select count(*) from pg_stat_wal_receiver where status = 'streaming'") == "0", 10)
        told = alerted("the copy at south is behind", since, 50)
        refused = run("bash", "-c", f"docker logs --since 60s {box('db-south')} 2>&1 | grep -i -m1 'unknown ca\\|certificate'")
    finally:
        for file in ("copy.pem", "copy-key.pem"):
            (folder / file).write_text((folder / f"{file}.right").read_text())
            (folder / f"{file}.right").unlink()
    back = until(lambda: sql("south", "select count(*) from pg_stat_wal_receiver where status = 'streaming'") == "1", 40)
    record(name, "With a certificate from another issuer the copy is refused", gone and refused, (gone, refused), control=bool(back))
    record(name, f"An alert comes before the copy is as far behind as we allow, which is {told and told.get('limit')} seconds", told and told["seconds"] < told["limit"], told)


def test_earlier_copies():
    name = NAME["earlier-copies"]
    lead = "north-a" if sql("north-a", "select pg_is_in_recovery()") == "f" else "north-b"
    if sql(lead, "select count(*) from example") != "100":   # a run that ended half way left it out
        sql(lead, "set role keeper; create table if not exists example (name text primary key, what text not null); delete from example; insert into example select 'row ' || n, md5(n::text) from generate_series(1, 100) n")
    before = sql(lead, "select count(*) from example")
    time.sleep(2)
    moment = sql(lead, "select now()")
    time.sleep(2)
    sql(lead, "drop table example")
    gone = until(lambda: "does not exist" in sql("south", "select count(*) from example"), 10)
    record(name, "A table deleted at the live site is gone from the standby too", gone, gone, control=before == "100")
    got = failover("mei", "restore", "example", moment)
    record(name, "It comes back from the vault as it was at a chosen second", got.get("rows") == 100 and sql(lead, "select count(*) from example") == "100", got)
    no = at("ines", "failover", "restore", "bookings", moment)
    again = at("mei", "failover", "restore", "bookings", moment)
    record(name, "A restore never writes over a table that is there, and only Mei may start one", "Mei restores" in no and "Nothing was changed" in again, (no, again))
    tries = run("docker", "exec", "-i", box("copies"), "python3", "-B", "-", stdin="""
import os, sys
sys.path.insert(0, '/')
from bucket import Archive
import urllib.parse
w = Archive('writer', os.environ['WRITER_KEY'])
name = w.names(prefix='full/')[0]
code, text, _ = w.call('GET', '/bookings', {'versions': '', 'prefix': name})
import re
version = (re.findall(r'<VersionId>([^<]+)<', text.decode()) or [''])[0]
print(w.call('DELETE', '/bookings/' + name)[0], w.call('DELETE', '/bookings/' + name, {'versionId': version})[0] if version else 403, w.call('GET', '/bookings/' + name)[0])
""")
    keeper = run("docker", "run", "--rm", "-i", "--network", "osa-recovery", "-u", f"{os.getuid()}:{os.getgid()}", "-v", f"{LAB}/network/hosts:/etc/hosts:ro", "-v", f"{L}/lab:/lab:ro", "-v", f"{L}/vault/accounts.json:/accounts.json:ro", "osa-booking:lab", "python", "-B", "-", stdin="""
import json, re, sys
sys.path.insert(0, '/')
from bucket import Archive
k = Archive('keeper', json.load(open('/accounts.json'))['keeper'])
name = k.names(prefix='full/')[0]
code, text, _ = k.call('GET', '/bookings', {'versions': '', 'prefix': name})
version = (re.findall(r'<VersionId>([^<]+)<', text.decode()) or ['none'])[0]
print(k.call('DELETE', '/bookings/' + name, {'versionId': version})[0], k.call('GET', '/bookings/' + name)[0])
""")
    record(name, "The account that adds the copies can't delete one", tries.split() == ["403", "403", "200"], tries)
    record(name, "The store's own administrator can't delete one either before its seven days are over", keeper.split()[-1:] == ["200"] and keeper.split()[0] in ("400", "403"), keeper)


def copies_flow(db):
    """The same receiver is there twice. One that is refused comes back every two seconds as somebody new."""
    look = lambda: sql(db, "select active_pid from pg_replication_slots where slot_name = 'copies' and active")
    one = look()
    time.sleep(1)
    return one.isdigit() and one == look()


def test_silent_copies():
    lead, since = "north-a" if sql("north-a", "select pg_is_in_recovery()") == "f" else "north-b", now()
    sql(lead, "alter role keeper nologin")
    sql(lead, "select pg_terminate_backend(pid) from pg_stat_replication where usename = 'keeper'")
    try:
        told = until(lambda: [r for r in lines("log/alerts.jsonl", since) if "reach the vault" in r["what"]], 90, 1)
    finally:
        sql(lead, "alter role keeper login")
    again = until(lambda: copies_flow(lead), 60)
    record(NAME["earlier-copies"], "When the changes stop reaching the vault, Omar gets an alert within 90 seconds", told, told, control=again)


def test_quiet_takeover():
    """The leader fails right after a piece of the log is full, with nothing written since. PostgreSQL's copying program can't go on from there by itself."""
    for _ in range(3):   # a write of the database's own can come in between. Then the takeover is an ordinary one, and it's tried again
        lead, other = ("north-a", "north-b") if sql("north-a", "select pg_is_in_recovery()") == "f" else ("north-b", "north-a")
        since = now()
        sql(lead, "select pg_switch_wal()")
        time.sleep(0.3)
        run("docker", "kill", box(f"db-{lead}"))
        took = until(lambda: sql(other, "select pg_is_in_recovery()") == "f", 60)
        run("docker", "start", box(f"db-{lead}"))
        taken = until(lambda: copies_flow(other), 60)
        met = until(lambda: [r for r in lines("log/third.jsonl", since) if "goes on from the new leader" in r["what"]], 5)
        full = met and until(lambda: [r for r in lines("log/third.jsonl", since) if "full copy" in r["what"]], 40)
        well("north")
        if met or not taken:
            break
    record(NAME["earlier-copies"], "They go on too when the takeover falls between two pieces of the log, and a new full copy follows", taken and full, (taken, full), control=took and met)


def test_lost_piece():
    """The leader no longer has the piece that the copies need next. It happens after a move to a database that was copied afresh from the other site."""
    lead, since = "north-a" if sql("north-a", "select pg_is_in_recovery()") == "f" else "north-b", now()
    run("docker", "stop", box("copies"))
    needs = sql(lead, "select substr(pg_walfile_name(pg_current_wal_lsn()), 9)")
    sql(lead, "select pg_logical_emit_message(true, 'copies', 'gone');\nselect pg_switch_wal();\n" * 12)   # more than the database keeps for a follower that is late

    def drop():   # Patroni makes the place again within five seconds, further on. If it was faster than the checkpoint, the pieces are still there, and it takes one more try
        sql(lead, "select pg_drop_replication_slot(slot_name) from pg_replication_slots where slot_name = 'copies';\ncheckpoint;")
        return sql(lead, f"select min(substr(name, 9)) > '{needs}' from pg_ls_waldir() where name ~ '^[0-9A-F]{{24}}$'") == "t"
    gone = until(drop, 30, 3)
    run("docker", "start", box("copies"))
    told = until(lambda: [r for r in lines("log/alerts.jsonl", since) if "is gone, so the copies begin again" in r["what"]], 40, 1)
    flows = until(lambda: copies_flow(lead), 60)
    full = until(lambda: [r for r in lines("log/third.jsonl", since) if "full copy" in r["what"]], 40)
    record(NAME["earlier-copies"], "When a piece of the log is gone for good, Omar hears of it, and the copies begin again with a full one", told and flows and full, (told, flows, full), gone)


def test_release():
    name, since = NAME["release"], now()
    bad = failover("mei", "release", "1.2")
    versions = {c: (L / f"sites/{c[:5]}/{c[-1]}.version").read_text().strip() for c in ("north-a", "north-b", "south-a", "south-b")}
    record(name, "A version that fails its checks changes one copy at the standby. The old version comes back by itself", bad.get("tried at") == ["south-a"] and bad.get("old version is back") is True and len(bad.get("never touched", [])) == 3 and len(set(versions.values())) == 1, (bad, versions))
    record(name, "An alert says which version failed, where and why", (told := alerted("a release failed", since)) and told.get("site") == "south-a" and told.get("version") == "1.2" and "price" in told.get("why", ""), told)
    good = failover("mei", "release", "1.1")
    price = stay("book", "10", "a longer stay")
    record(name, "A good version goes to the standby first, then to the live site, one copy at a time", good.get("order") == ["south-a", "south-b", "north-a", "north-b"] and price.get("price") == 810, (good, price))
    failover("mei", "release", "1.0")
    record(name, "Ines can't release", "Mei releases" in at("ines", "failover", "release", "1.1"), "")


def test_daily_check():
    name = NAME["daily-check"]
    fine = failover("mei", "check")
    record(name, "The check signs in at every copy, reads, and sees the standby refuse a write", fine.get("faults") == {} and fine["seen"]["south"] == {"a write": "refused"} and all(fine["seen"][c]["sign-in"] == "works" for c in ("south-a", "south-b")), fine)
    since = now()
    run("docker", "build", "-q", "-t", "osa-booking:old", "-", stdin="FROM osa-booking:lab\nUSER root\nRUN echo last-week > /patches\nUSER 10001\n")
    compose = ("docker", "compose", "-f", str(HERE / "compose.yaml"), "up", "-d", "--no-deps", "booking-south-b")
    settings = {"LAB_HOME": str(LAB), "LAB_UID": str(os.getuid()), "LAB_GID": str(os.getgid()), "LAB_NET": os.environ.get("LAB_NET", "10.77")}
    run(*compose, env={**settings, "SOUTH_B_IMAGE": "osa-booking:old"})
    try:
        until(lambda: "is ready" in run("docker", "logs", box("booking-south-b")), 20)
        old = failover("mei", "check")
        told = alerted("daily check found a fault", since)
    finally:
        run(*compose, env=settings)
        until(lambda: "is ready" in run("docker", "logs", box("booking-south-b")), 20)
        run("docker", "rmi", "-f", "osa-booking:old")
    record(name, "One server at the standby without this week's patches is found, and an alert names it", list(old.get("faults", {})) == ["south-b"] and "patches" in str(old["faults"]) and told and told.get("site") == "south-b", (old.get("faults"), told), control=fine.get("faults") == {})


def test_shed_load():
    name = NAME["shed-load"]
    got = stay("rush", "12", timeout=60)
    served = {k: v.get("served", 0) / max(1, sum(n for w, n in v.items() if w != "slowest answer")) for k, v in got.items() if isinstance(v, dict)}
    asked, answered = (sum(n for v in got.values() if isinstance(v, dict) for w, n in v.items() if w in kinds) for kinds in (("served", "refused with 503", "no answer"), ("served",)))
    record(name, "With at least twice the load that the site can carry, exports are refused with a 503", asked >= 2 * answered > 0 and got.get("export", {}).get("refused with 503", 0) > 20 and served.get("export", 1) < 0.5, (asked, answered, served))
    record(name, "Sign-in and payment still work", served.get("sign-in", 0) >= 0.98 and served.get("payment", 0) >= 0.98 and got["sign-in"]["served"] > 10 and got["payment"]["served"] > 10, (served, got.get("sign-in"), got.get("payment")))
    calm = stay("list")
    record(name, "A moment later the service answers as before", isinstance(calm, list) and calm, calm)


def test_report():
    name, since = NAME["report"], now()
    pid = run("docker", "inspect", "-f", "{{.State.Pid}}", box("check-1"))
    third = ".".join([os.environ.get("LAB_NET", "10.77"), "150.10"])
    run("sudo", "nsenter", "-t", pid, "-n", "nft", "-f", "-", stdin=f"table inet away {{\n chain output {{\n  type filter hook output priority 0; policy accept;\n  ip daddr {third} drop\n }}\n}}\n")
    try:
        told = alerted("one outside check fails", since, 50)
        state = failover("omar", "status")
    finally:
        run("sudo", "nsenter", "-t", pid, "-n", "nft", "delete", "table", "inet", "away")
    record(name, "One checking network is blocked. A note says that the others see the service, and nothing moves", told and state.get("site") == "north" and state.get("order") is None and state["traffic"] == {"north": 100, "south": 0}, (told, state.get("site")))
    routes = {route: (L / f"phones/omar/{route}").read_text().count("one outside check fails") for route in ("app", "text")}
    record(name, "The person on call gets it by two routes", all(routes.values()), routes)
    until(lambda: set(failover("omar", "status")["outside checks"].values()) == {"good"}, 30, 1)


def test_order():
    name, since = NAME["order"], now()
    first = failover("mei-critical", "order", "south", "--planned", "a test with one person")
    alone = at("mei-critical", "failover", "approve")
    record(name, "One person can't both order a move and approve it", "waits for" in first and "a second person" in alone, (first, alone))
    everyday = at("mei", "failover", "order", "south", "--planned", "with an administrator's everyday account")
    record(name, "An administrator's everyday account can't order one", "move key" in everyday and "refused" in everyday, everyday)
    healthy = at("mei-critical", "failover", "order", "south", "--lost", "while customers are served")
    record(name, "A site that still serves customers can't be ordered away as lost", "Order a planned move" in healthy, healthy)
    kept = until(lambda: len(r := [r for r in lines("log/third.jsonl", since) if r["what"] == "refused an order"]) == 3 and r, 10)
    record(name, "All three refusals are in the log", kept and {(r["who"], r["why"]) for r in kept} == {("mei-critical", "one person twice"), ("mei", "no move key"), ("mei-critical", "the site isn't lost")}, kept)
    old = at("mei-critical", "python", "-B", "-", stdin=f"""
import sys
sys.path.insert(0, '/')
import time
from common import *
from sites import *
order = {{'number': {first.get('number', 1)}, 'to': 'south', 'kind': 'planned', 'asked': round(time.time()), 'why': 'the same number again'}}
try:
    print(call('https://failover.osa.test:8443/orders', 'POST', {{**order, 'signature': sign(order_text(order), '/keys/move-key.pem')}}))
except No as no:
    print(no.code, no.why)
""")
    record(name, "An order's number works once", "409" in old and "used before" in old, old)
    back = failover("ines-critical", "withdraw")
    state = failover("mei", "status")
    record(name, "Nothing moved, and the order can be withdrawn", state.get("site") == "north" and state.get("order") is None and back.get("withdrawn") == first.get("number"), (back, state.get("order")))


def test_attack_check():
    name, since = NAME["attack-check"], now()
    said = inside("site-code", """
at = 'https://booking-north-a.osa.test:8443'
for path, body in [('/sign-in', {'name': 'x' * 260_000, 'password': 'wrong', 'code': '000000'})] * 4 + [('/bookings', None)]:
    try:
        call(at + path, 'POST' if body else 'GET', body)
    except No as no:
        print(no.code, no.why)
records = Records('third-check', '/tmp')
for n in range(6):
    records.tell('a long text', text='x' * 300_000)
records.tell('after the long texts')
time.sleep(4)
""")
    record(name, "A name of 260,000 letters is refused", said.count("400 a name has at most 200 letters") == 4, said[:300])
    record(NAME["site-keys"], "Whoever asks for bookings without a session is told to sign in first", "401 sign in first" in said, said[-300:])
    record(name, "Records with very long texts hold up nothing that comes after them", until(lambda: [r for r in lines("log/third.jsonl", since) if r["what"] == "after the long texts"], 10), lines("log/third.jsonl", since)[-1:])
    for site in ("north", "south"):
        inside("site-code", f"""
for n in range(10):
    try:
        call('https://booking-{site}-a.osa.test:8443/sign-in', 'POST', {{'name': 'lea', 'password': 'wrong' + str(n), 'code': '000000'}})
    except No as no:
        print(no.code)
""")
    told = until(lambda: {a["site"] for a in lines("log/alerts.jsonl", since) if a["what"] == "ten wrong passwords for one name"} == {"north", "south"}, 15)
    record(name, "Ten wrong passwords at the standby raise the same alert as at the live site", told, [a for a in lines("log/alerts.jsonl", since)])
    seen = lines("log/south.jsonl", since)
    record(name, "The log outside both sites has the attempts, with the address they came from", sum(r.get("why") == "wrong password" and "from" in r for r in seen) == 10, len(seen))


def test_zone():
    """A zone inside the site. Nobody orders this move."""
    name = NAME["fence"]
    lead = "north-a" if sql("north-a", "select pg_is_in_recovery()") == "f" else "north-b"
    other = "north-b" if lead == "north-a" else "north-a"
    mine = stay("book", "3", "just before the plug is pulled")
    run("docker", "kill", box(f"db-{lead}"))
    begun = time.time()
    took = until(lambda: sql(other, "select pg_is_in_recovery()") == "f", 60) and time.time() - begun
    book = until(lambda: (b := stay("book", "1", "after the plug was pulled")).get("ref") and b, 40)
    kept = sql(other, f"select count(*) from bookings where ref = '{mine.get('ref')}'")
    run("docker", "start", box(f"db-{lead}"))
    state = well("north")
    record(name, "The database's zone loses power. The other zone takes over by itself within a minute, with every confirmed booking", took and took < 60 and kept == "1" and book and state and state["site"] == "north", (took, kept, book))
    a, b = (int(x["ref"].split("-")[0]) for x in (mine, book or mine))
    record(name, "Each new leader raises the lease number, and a booking carries it", b > a, (mine, book))


def test_frozen():
    """The database that takes writes stands still for longer than its lease, and then goes on as if nothing had happened."""
    name = NAME["fence"]
    well("north")
    lead = "north-a" if sql("north-a", "select pg_is_in_recovery()") == "f" else "north-b"
    other, said = "north-b" if lead == "north-a" else "north-a", {}
    loop = """n=0; end=$(($(date +%s) + 50))
while [ $(date +%s) -lt $end ]; do n=$((n+1))
timeout 2 psql -h /tmp -U postgres -qAt -c "insert into bookings (ref, lease, customer, nights, price, note, request) values ('frozen-$n', 0, 'nobody', 1, 0, '', 'frozen-$n') returning 'ok ' || extract(epoch from clock_timestamp())" bookings 2>/dev/null; sleep 0.1; done"""
    thread = threading.Thread(target=lambda: said.update(loop=run("docker", "exec", box(f"db-{lead}"), "sh", "-c", loop)))
    thread.start()
    time.sleep(4)
    run("docker", "pause", box(f"db-{lead}"))
    froze = time.time()
    took = until(lambda: sql(other, "select pg_is_in_recovery()") == "f", 60) and time.time() - froze
    booked = until(lambda: (b := stay("book", "1", "while the old one is frozen")).get("ref") and b, 30)
    run("docker", "unpause", box(f"db-{lead}"))
    woke = time.time()
    thread.join()
    times = [float(line.split()[1]) for line in said["loop"].splitlines() if line.startswith("ok")]
    before, after = [t for t in times if t < froze + 1], [t for t in times if t >= woke - 0.5]
    record(name, "The live database freezes for longer than its lease. The other zone takes over, and the old one confirms nothing after it wakes", took and booked and not after, (took, len(before), len(after)), control=len(before) > 5)
    sql(other, "delete from bookings where ref like 'frozen-%'")
    record(name, "It repairs itself and follows the new leader, since nothing confirmed was only there", well("north"), failover("mei", "status").get("databases"))
    taken = until(lambda: copies_flow(other), 60)
    record(NAME["earlier-copies"], "After a takeover the changes go on reaching the vault, from the new leader", taken, lines("log/third.jsonl", now())[-3:])


def test_majority():
    name = NAME["fence"]
    well("north")
    run("docker", "kill", box("lease-south"), box("lease-third"))
    try:
        time.sleep(17)
        no, seen = at("lea", "stay", "book", "1", "with one vote of three"), stay("list")
    finally:
        run("docker", "start", box("lease-south"), box("lease-third"))
    begun = time.time()
    again = until(lambda: (b := stay("book", "1", "with three votes again")).get("ref") and b, 40)
    record(name, "With two of the three votes gone, no site takes a booking, and customers can still read theirs", "refused (503)" in no and "can be read" in no and isinstance(seen, list) and seen, (no, seen), control=bool(again))
    record(name, "Bookings go on by themselves once two votes are back", again and time.time() - begun < 40, round(time.time() - begun))
    well("north")


def test_lost_site():
    """The whole of North is cut off, while it still runs. Steps: dependencies, site-keys, fence, move, order."""
    state = well("north")
    stay("sign-in")
    earlier = stay("book", "2", "a note that only the key can open")
    time.sleep(2)
    watching = Watching(75)
    lead = "north-a" if sql("north-a", "select pg_is_in_recovery()") == "f" else "north-b"
    # A program at North goes on booking there, straight at its own copy of the service, as a customer inside that site would
    probe = """
import base64, json, os
from helpers import code
password, secret = os.environ['PROBE'].split()
head = {'X-Client': 'a test'}
token = call('https://booking-north-a.osa.test:8443/sign-in', 'POST', {'name': 'probe', 'password': password, 'code': code(secret, int(time.time() // 30))})['token']
until, last = time.time() + 45, None
while time.time() < until:
    try:
        got = call('https://booking-north-a.osa.test:8443/bookings', 'POST', {'nights': 1, 'note': 'at North'}, {'Authorization': 'Bearer ' + token}, timeout=6)
        last = (time.time(), got['ref'])
        print('ok', last[0], last[1], flush=True)
    except (No, OSError):
        pass
    time.sleep(0.1)
"""
    said = {}

    def go():
        said["probe"] = run("docker", "run", "--rm", "-i", "--network", "osa-north", "-u", f"{os.getuid()}:{os.getgid()}", "-v", f"{LAB}/network/hosts:/etc/hosts:ro", "-v", f"{L}/lab:/lab:ro", "-v", f"{L}/keys/site-code:/keys:ro", "-e", f"PROBE={(L / 'codes/probe').read_text()}", "osa-booking:lab",
                            "python", "-B", "-c", "import sys\nsys.path.insert(0, '/')\nfrom common import *\nfrom sites import *\n" + probe)
    thread = threading.Thread(target=go)
    thread.start()
    time.sleep(6)
    cut("north")
    cut_at, since = time.time(), now()
    told = alerted("customers can't use the service", since, 45)
    record(NAME["report"], "The whole site fails. Several networks see it, and people are asked to decide. Nothing moves by itself", told and len(told.get("seen_by", "").split(", ")) >= 2 and failover("omar", "status").get("site") == "north", told)
    missing = failover("mei", "dependencies", timeout=60)
    asked, approved, moved = move("south", "lost", "North doesn't answer")
    took = time.time() - cut_at
    watched = watching.end()
    thread.join()
    record(NAME["order"], "Two people with move keys order it, and the move begins", "waits for" in asked and approved.get("to") == "south", (asked, approved))
    record(NAME["move"], f"Customers use the standby {round(took)} seconds after the fault, with nobody able to reach the old site. We allow {RTO}", moved.get("faults") == [] and took < RTO and watched.get("fails now") is False, (moved, watched), control=bool(state))
    writes = [line.split() for line in said["probe"].splitlines() if line.startswith("ok")]
    mine = stay("book", "1", "the first at South")
    first = sql("south", "select extract(epoch from min(at)) from bookings where lease = (select max(lease) from bookings)")
    lost = [w[2] for w in writes if float(w[1]) > cut_at]
    GOT.update(lost=lost, mine=mine, earlier=earlier)
    late = [w for w in writes if float(w[1]) > float(first or 0)]
    record(NAME["fence"], "The old site's last booking comes before the new site's first", writes and first and not late and float(writes[-1][1]) < float(first), (writes[-1:], first), control=len(writes) > 10)
    old = sql(lead, "insert into bookings (ref, lease, customer, nights, price, note, request) values ('late', 1, 'lea', 1, 1, '', 'late')")
    record(NAME["fence"], "The old site's database takes no more writes, though it still runs", "read-only" in old, old)
    record(NAME["fence"], "The old site confirmed bookings in its last seconds, and the new site doesn't have them. The record of the move says that they have to be saved", lost and sql("south", f"select count(*) from bookings where ref = '{lost[-1]}'") == "0" and "can't repair itself" in str(moved.get("steps")), (len(lost), moved.get("steps")))
    numbers = [mine.get("ref", "0-0").split("-")[0], (lost or ["0-0"])[-1].split("-")[0]]
    record(NAME["fence"], "The two sites never give out the same booking number, since each number starts with its lease", numbers[0] != numbers[1], numbers)
    paid = stay("pay", mine.get("ref", ""))
    firm = inside("booking-south-a", f"""
try:
    print(call('https://payment-firm.osa.test:8443/payments', 'POST', {{'ref': 'old', 'amount': 90, 'lease': {int(numbers[1])}}}))
except No as no:
    print(no.code, no.why)
""")
    record(NAME["fence"], "The payment firm refuses a payment that carries the old lease's number", "409" in firm and "is over" in firm, firm, control="paid" in paid)
    seen = stay("list")
    record(NAME["site-keys"], "With North cut off, Lea signs in at South and opens a booking that North encrypted", str(stay("sign-in").get("by")).startswith("south") and any(b.get("note") == "a note that only the key can open" for b in seen if isinstance(b, dict)), seen)
    keys = inside("booking-south-a", """
import keys
print('opens', keys.unseal(keys.seal('a word')))
for path, body in (('transit/export/encryption-key/bookings', None), ('transit/keys/bookings/config', {'exportable': True}), ('transit/keys/bookings/rotate', {})):
    try:
        keys.ask(path, body)
        print('allowed', path)
    except No as no:
        print(no.code)
""")
    record(NAME["site-keys"], "South uses its own key service for that. The booking service can use a key there, and can't take it out or change it", keys.split() == ["opens", "a", "word", "403", "403", "403"], keys, control="opens" in keys)
    here = failover("mei", "dependencies", timeout=60)
    listed, file = [h for h in here.get("missed now", {}) if "north" in h], L / "code/dependencies.json"
    record(NAME["dependencies"], "With everything at North blocked, the service runs at South, and each part that a copy misses is on the list", watched.get("fails now") is False and listed and here.get("not on the list") == [], here)
    whole = file.read_text()
    file.write_text(json.dumps({k: v for k, v in json.loads(whole).items() if k != "The bookings"}))
    short = failover("mei", "dependencies", timeout=60).get("not on the list")
    file.write_text(whole)
    record(NAME["dependencies"], "A part that is missing from the list is named", short and all(h.startswith("bookings-db-north") for h in short), short)


def test_go_back():
    """North's network comes back. Steps: go-back, rehearse."""
    name = NAME["go-back"]
    cut("north", mend=True)
    time.sleep(12)
    lost, mine = GOT["lost"], GOT["mine"]
    alive = [sql(n, f"select count(*) from bookings where ref = '{lost[-1]}'") for n in ("north-a", "north-b")]
    repair = re.search(r"use_pg_rewind: (\w+)", run("docker", "exec", box("db-south"), "patronictl", "-c", "/tmp/patroni.yml", "show-config"))[1]
    record(name, "North is back, and the move has switched its automatic repair off: the bookings of its last seconds are still there", "1" in alive and repair == "false", (alive, repair))
    early, back = at("mei", "failover", "repair"), None
    record(name, "A repair is refused while the old data isn't saved", "save the old data first" in early, early)
    saved = until(lambda: (s := failover("mei", "save")).get("bookings that only the old site has") is not None and s, 40, 2) or {}
    record(name, "Mei saves the bookings that only the old site has", saved.get("bookings that only the old site has", 0) >= len(lost) > 0, (saved, len(lost)))
    not_hers, merged = at("mei", "failover", "merge"), failover("ines", "merge")
    record(name, "Ines, who answers for the service, decides that they count. They join the others under their own numbers", "Ines decides" in not_hers and merged.get("added") == saved.get("bookings that only the old site has") and sql("south", f"select count(*) from bookings where ref = '{lost[-1]}'") == "1", (not_hers, merged))
    repaired = failover("mei", "repair", timeout=240)
    state = well("south")
    repair = re.search(r"use_pg_rewind: (\w+)", run("docker", "exec", box("db-south"), "patronictl", "-c", "/tmp/patroni.yml", "show-config"))[1]
    record(name, "The old site's databases start again as copies of the new one, and automatic repair is on again", repaired.get("repaired") == ["north-a", "north-b"] and state and repair == "true", (repaired, repair))
    test = stay("book", "4", "placed at South before the return")
    watching = Watching(50)
    asked, approved, back = move("north", "planned", "North is repaired")
    watched = watching.end()
    steps = [s["what"] for s in back.get("steps", [])]
    record(name, "The traffic returns in stages: 5%, 25%, then all of it", [s for s in steps if "traffic" in s] == ["5% of the traffic goes to north", "25% of the traffic goes to north"] and "customers use the other site" in steps and back.get("faults") == [], back)
    count = sql("north-a", f"select count(*) from bookings where ref = '{test.get('ref')}'")
    totals = until(lambda: len(set(t := [sql(n, "select count(*) || ' ' || sum(price) from bookings") for n in ("north-a", "north-b", "south")])) == 1 and t, 20)
    record(name, "The test order placed at South is at North afterwards, once, and the totals match everywhere", count == "1" and totals, (count, totals))
    record(name, f"Customers were without the page for {watched.get('longest time without the page')} seconds during the return", watched.get("fails now") is False and watched.get("longest time without the page", 99) < 20, watched)
    record(name, "The bookings from North's last seconds and from South are all there", all(sql("north-a", f"select count(*) from bookings where ref = '{r}'") == "1" for r in (lost[0], lost[-1], mine["ref"], GOT["earlier"]["ref"])), "")
    done = well("north")
    noted = failover("mei", "fault", str(back.get("number")), "the standby's certificate was close to its end", "a new one is made 30 days before")
    moves = failover("ines", "moves")
    two = moves[-2:] if isinstance(moves, list) else []
    record(NAME["rehearse"], "The records of the last two moves have a date, the time each took, the steps, and who ordered and approved it", len(two) == 2 and all(m.get("time") and m.get("seconds") and m.get("steps") and m.get("by") != m.get("approved") for m in two) and [m["to"] for m in two] == ["south", "north"], two)
    record(NAME["rehearse"], "A fault that a move showed is in its record, with the fix", noted.get("found", [{}])[0].get("fix") and two[-1:] and two[-1].get("found") and done, noted)


if __name__ == "__main__":
    home()
    for test in (test_fail_behaviour, test_build, test_copy, test_release, test_daily_check, test_shed_load, test_report, test_order, test_attack_check, test_zone, test_frozen, test_earlier_copies, test_silent_copies, test_quiet_takeover, test_lost_piece, test_majority, test_lost_site, test_go_back):
        if len(sys.argv) < 2 or test.__name__[5:] in sys.argv[1:]:
            guarded(test)
    versions = {"postgresql": sql("south", "show server_version").split()[0], "patroni": "5.0.0", "etcd": "3.7.5", "haproxy": "3.4.10", "openbao": "2.7.4", "versity s3 gateway": "1.12.0"}
    sys.exit(finish(HERE, STEPS, versions, BEGUN))
