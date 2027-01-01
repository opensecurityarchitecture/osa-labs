"""
Keeps both sites as the code has them. It puts back a setting that somebody changed by hand, releases a version to one copy at a time,
and checks every day that the standby could take over: sign-in, a read, a write that is refused, patches, settings, certificates and clocks.
"""

import hashlib
import json
import shutil
import socket
import ssl
import threading
import time
from pathlib import Path

import psycopg

import database
from common import PAIR, No, keep, load
from sites import COPIES, DATABASES, SITES, Records, call, cluster, leader, serve
from helpers import code

CODE, STATE, lock = Path("/code"), Path("/state"), threading.Lock()
records, last = Records("site-code"), load(STATE / "daily.json", {})
ENDS = [f"booking-{c}.osa.test:8443" for c in COPIES] + [f"bookings-db-{d}.osa.test:8008" for d in DATABASES] + ["bookings.osa.test:8443"] + [f"keys-{s}.osa.test:8200" for s in SITES]


def alert(what, **about):
    records.tell(what, alert=True, **about)


def split(copy):
    site, _, letter = copy.partition("-")
    return Path("/sites") / site, letter


def state(copy):
    return call(f"https://booking-{copy}.osa.test:8443/state", timeout=5)


def wanted():
    return hashlib.sha256(json.dumps(load(CODE / "settings.json", {}), sort_keys=True).encode()).hexdigest()[:16]


def put_back():
    """Every ten seconds: is each site's file still the one from the code? A difference is an alert, and the code wins."""
    while True:
        for site in SITES:
            here = Path("/sites") / site / "settings.json"
            if here.exists() and load(here, None) != load(CODE / "settings.json", {}):
                was, code_has = load(here, {}), load(CODE / "settings.json", {})
                keep(here, code_has)
                alert("a setting was changed by hand, and is as the code has it again", at=site, changed=sorted(k for k in {**was, **code_has} if was.get(k) != code_has.get(k)))
        time.sleep(10)


def in_use():
    """The site that customers use, so that a release starts at the other one."""
    return DATABASES.get(leader(cluster()), "north")


def good(copy, version):
    """The checks of a release: the new version answers, and it charges what the test table says."""
    until, why = time.time() + 12, "it doesn't answer"
    while time.time() < until:
        try:
            got = state(copy)
            wrong = {k: got.get(k) for k, v in load(CODE / "checks.json", {}).items() if got.get(k) != v}
            if got["version"] == version:
                return f"{wrong} instead of {load(CODE / 'checks.json', {})}" if wrong else None
        except (No, OSError) as error:
            why = str(error)[:100]
        time.sleep(0.5)
    return why


def release(ask):
    if ask.person != "mei":
        raise No(403, "Mei releases")
    version, old = str(ask.body["version"]), (CODE / "version").read_text().strip()
    if not Path(f"/versions/{version}.py").exists():
        raise No(404, f"there's no version {version}")
    with lock:
        live, done = in_use(), []
        for copy in sorted(COPIES, key=lambda c: (c.startswith(live), c)):   # the standby first, and one copy at a time
            folder, letter = split(copy)
            state(copy)   # a site that can't be reached stops the release here
            (folder / f"{letter}.version").write_text(version)
            done.append(copy)
            why = good(copy, version)
            if why:
                for back in done:
                    at, one = split(back)
                    (at / f"{one}.version").write_text(old)
                well = all(good(b, old) is None for b in done)
                alert("a release failed its checks, and the old version is back", version=version, at=copy, why=why)
                return {"released": False, "tried at": done, "why": why, "old version is back": well, "never touched": [c for c in COPIES if c not in done]}
        (CODE / "version").write_text(version)
    records.tell("released", version=version, by=ask.person, order=done)
    return {"released": True, "order": done, "version": version}


def expires(end):
    """Days until this certificate ends."""
    host, _, port = end.partition(":")
    context = ssl.create_default_context(cafile="/lab/trust.pem")
    context.load_cert_chain(*PAIR)
    with socket.create_connection((host, int(port)), timeout=4) as wire, context.wrap_socket(wire, server_hostname=host) as shown:
        return round((ssl.cert_time_to_seconds(shown.getpeercert()["notAfter"]) - time.time()) / 86400, 1)


def refuses_writes(site):
    """The standby's database has to refuse a change. Two sites that both take writes are worse than one that is down."""
    for name in (n for n, at in DATABASES.items() if at == site):
        with psycopg.connect(f"host=bookings-db-{name}.osa.test {database.TLS}", autocommit=True) as db:
            try:
                with db.transaction(force_rollback=True):
                    db.execute("insert into bookings (ref, lease, customer, nights, price, note, request) values ('check', 0, 'probe', 1, 0, '', 'check')")
                return f"{name} takes writes"
            except psycopg.errors.ReadOnlySqlTransaction:
                pass
    return None


def daily(ask=None):
    """Everything that has to be right on the day of a move. Each copy is asked by itself, so a fault at one doesn't hide behind the other."""
    live, faults, seen = in_use(), {}, {}
    password, secret = Path("/codes/probe").read_text().split()
    version, patches = (CODE / "version").read_text().strip(), (CODE / "patches").read_text().strip()

    def fault(where, what):
        faults.setdefault(where, []).append(what)
    for copy in COPIES:
        try:
            begun, got = time.time(), state(copy)
            off = got["time"] - (begun + time.time()) / 2
            for name, is_, should in (("version", got["version"], version), ("patches", got["patches"], patches), ("settings", got["settings"], wanted())):
                if is_ != should:
                    fault(copy, f"{name}: {is_}, and the code has {should}")
            if abs(off) > 2:
                fault(copy, f"the clock is {off:.0f} s off")
            at = f"https://booking-{copy}.osa.test:8443"
            token = call(f"{at}/sign-in", "POST", {"name": "probe", "password": password, "code": code(secret, int(time.time() // 30))})["token"]
            call(f"{at}/bookings", headers={"Authorization": f"Bearer {token}"})
            seen[copy] = {"sign-in": "works", "a read": "works", "bookings in its own copy": got["bookings in this site's own copy"]}
        except (No, OSError, KeyError) as error:
            fault(copy, f"{type(error).__name__}: {error}"[:140])
    standby = next(s for s in SITES if s != live)
    try:
        why = refuses_writes(standby)
        seen[standby] = {"a write": "refused"}
        if why:
            fault(standby, why)
    except psycopg.Error as error:
        fault(standby, f"its database can't be asked: {str(error)[:100]}")
    for end in ENDS:
        try:
            days = expires(end)
            if days < 7:
                fault(end, f"the certificate ends in {days} days")
        except OSError as error:
            fault(end, f"no answer: {error}"[:80])
    last.clear()
    last.update(when=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), standby=standby, seen=seen, faults=faults)
    keep(STATE / "daily.json", last)
    for where, what in faults.items():
        alert("the daily check found a fault", at=where, faults=what)
    return last


def dependencies(ask):
    """What each copy called, and what didn't answer. Every part that a copy misses has to be on the list, with what we decided about it."""
    listed, missing = load(CODE / "dependencies.json", {}), {}
    for copy in COPIES:
        try:
            for host, answered in call(f"https://booking-{copy}.osa.test:8443/hosts", timeout=4).items():
                if not answered:
                    missing.setdefault(host, []).append(copy)
        except (No, OSError):
            missing.setdefault(f"booking-{copy}.osa.test", []).append("site-code")
    return {"missed now": missing, "not on the list": sorted(h for h in missing if not any(h in part["hosts"] for part in listed.values())), "list": {name: f"{part['decision']}: {part['why']}" for name, part in listed.items()}}


ROUTES = {("POST", "/release"): release, ("POST", "/check"): daily, ("GET", "/check"): lambda ask: last, ("GET", "/dependencies"): dependencies}


def answer(ask):
    if ask.person not in ("mei", "ines", "omar", "noor") or (ask.method, ask.path) not in ROUTES:
        raise No(403, "for the people who run the service")
    return ROUTES[ask.method, ask.path](ask)


def every_day():
    while True:
        time.sleep(24 * 3600)
        try:
            daily()
        except Exception as error:   # a check that stops quietly looks like a check that found nothing
            alert("the daily check itself failed", why=str(error)[:120])


if __name__ == "__main__":
    for copy in COPIES:   # a new lab, or a site that was built again
        folder, letter = split(copy)
        if not (folder / f"{letter}.version").exists():
            (folder / f"{letter}.version").write_text((CODE / "version").read_text())
        if not (folder / "settings.json").exists():
            shutil.copy(CODE / "settings.json", folder / "settings.json")
    threading.Thread(target=put_back, daemon=True).start()
    threading.Thread(target=every_day, daemon=True).start()
    print("the sites are kept as the code has them", flush=True)
    serve(answer)
