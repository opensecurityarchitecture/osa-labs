"""
Failover control, at the third place. It shows what the outside checks see, takes an order that two people sign, and carries it out in a fixed order:
the old lease ends, the other site's database takes writes, and then the customers follow. It never moves a site on its own.
"""

import base64
import json
import socket
import threading
import time
from pathlib import Path

import psycopg

import database
from common import No, keep, load, note, signed, stamp
from sites import COPIES, DATABASES, SITES, Records, call, cluster, leader, member, order_text, serve

STATE, MOVES, MOVERS = Path("/state/state.json"), Path("/state/moves.jsonl"), Path("/movers")
PATRONI = {"Authorization": "Basic " + base64.b64encode(b"failover:" + Path("/keys/patroni.key").read_bytes().strip()).decode()}   # a change at a database takes this too
LIMIT, STAGE = 60, 8   # seconds of bookings that may be lost with a site, and how long each step of a return is watched
TELL = ("mei", "ines", "omar", "noor", "idris")
lock, reports, current = threading.Lock(), {}, {"view": {}, "copied": {}}
state = load(STATE, {"site": "north", "traffic": {"north": 100, "south": 0}, "number": 0, "order": None, "repair": "on", "saved": None})
records = Records("failover")


def save_state():
    keep(STATE, state)


def alert(what, *to, **about):
    try:
        call("https://site-log.osa.test:8443/alerts", "POST", {"what": what, "to": to or ("omar", "mei"), **about}, timeout=2)
    except (No, OSError):
        print("no alert:", what, flush=True)


def director(*lines):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as door:
        door.settimeout(3)
        door.connect("/run/director/control.sock")
        door.sendall((";".join(lines) + "\n").encode())
        return b"".join(iter(lambda: door.recv(65536), b"")).decode()


def traffic(**share):
    """How much of the traffic each site gets, in percent. The program repeats it every two seconds, so a director that restarts gets it again."""
    state["traffic"] = {site: share.get(site, 0) for site in SITES}
    save_state()
    apply()


def apply():
    director(*(f"set weight service/{copy} {state['traffic'][copy.partition('-')[0]]}" for copy in COPIES))


def watch():
    """The view of the databases, the age of each copy, and the outside checks."""
    told = {}
    while True:
        time.sleep(2)
        try:
            apply()
        except OSError as error:
            print("the director doesn't answer:", error, flush=True)
        view, now = cluster(), time.time()
        with lock:
            if state["order"] and not state["order"].get("runs") and now - state["order"]["asked"] > 600:
                records.tell("an order ran out", number=state["order"]["number"], why="nobody approved it within 10 minutes")
                state["order"] = None
                save_state()
        current["view"], first = view, leader(view)
        for name in DATABASES:
            one = view.get(name, {})
            if name == first or one.get("state") == "streaming" and (one.get("lag") if isinstance(one.get("lag"), int) else 0) < 2**20:
                current["copied"][name] = now
            behind = now - current["copied"].setdefault(name, now)
            if first and behind > LIMIT / 3 and now - told.get(name, 0) > 60:
                told[name] = now
                alert(f"the copy at {name} is behind", seconds=round(behind), limit=LIMIT)
        failing = sorted(c for c, r in reports.items() if r["fails"] >= 3)
        kind = "the service" if len(failing) >= 2 else "one check" if failing else None
        if kind and now - told.get(kind, 0) > 60 and not (state["order"] or {}).get("runs"):
            told[kind] = now
            if kind == "the service":
                alert("customers can't use the service. Two people can order a move", site=state["site"], seen_by=", ".join(failing))
            else:
                alert("one outside check fails and the others don't, so the fault is on its network. No move", check=failing[0])


def report(ask):
    if not (ask.program or "").startswith("check-"):
        raise No(403, "for the outside checks")
    one = reports.setdefault(ask.program, {"fails": 0})
    one.update(fails=0 if ask.body["good"] else one["fails"] + 1, why=ask.body["why"], took=ask.body["took"], at=time.time())
    return {"noted": True}


def key_of(person):
    file = MOVERS / f"{person}.pub"
    if not person or not file.exists():
        records.tell("refused an order", who=person, why="no move key")
        raise No(403, f"{person} can't order or approve a move. That takes a move key, which an everyday or administrator account doesn't have")
    return str(file)


def ask_for(ask):
    """The first signature."""
    key, order = key_of(ask.person), {k: ask.body[k] for k in ("number", "to", "kind", "asked", "why")}
    with lock:
        if order["number"] != state["number"] + 1:
            records.tell("refused an order", who=ask.person, why="an old number")
            raise No(409, "that order number was used before. Each order gets a new one")
        if (state["order"] or {}).get("runs"):
            raise No(409, "a move is under way")
        if order["to"] not in SITES or order["to"] == state["site"] or order["kind"] not in ("planned", "lost") or not order["why"].strip():
            raise No(400, f"an order names the site that isn't in use, says whether it's planned or the old site is lost, and says why. {state['site']} is in use")
        if order["kind"] == "lost" and sum(r["fails"] > 0 for r in reports.values()) < 2:
            records.tell("refused an order", who=ask.person, why="the site isn't lost")
            raise No(409, f"{state['site']} still serves customers, as the outside checks see it. Order a planned move")
        if abs(time.time() - order["asked"]) > 60 or not signed(order_text(order), ask.body["signature"], key):
            records.tell("refused an order", who=ask.person, why="signature")
            raise No(403, "the signature doesn't fit this order")
        state.update(number=order["number"], order={**order, "by": ask.person})
        save_state()
    records.tell("a move is asked for", who=ask.person, number=order["number"], to=order["to"], why=order["why"])
    return {"number": order["number"], "waits for": "a second person with a move key, within 10 minutes"}


def approve(ask):
    """The second signature, over the same text. Then the move begins."""
    key, order = key_of(ask.person), state["order"]
    with lock:
        if not order or order.get("runs") or time.time() - order["asked"] > 600:
            raise No(409, "no order waits")
        if ask.person == order["by"]:
            records.tell("refused an order", who=ask.person, why="one person twice")
            raise No(403, "a second person has to approve it")
        if not signed(order_text(order) + b"|approved", ask.body["signature"], key):
            records.tell("refused an order", who=ask.person, why="signature")
            raise No(403, "the signature doesn't fit this order")
        order.update(approved=ask.person, runs=True)
        save_state()
    records.tell("a move is approved", who=ask.person, number=order["number"])
    threading.Thread(target=run, args=(order,), daemon=True).start()
    return {"number": order["number"], "to": order["to"], "began": stamp()}


def withdraw(ask):
    """Either of the people with a move key can take back an order that nobody approved yet."""
    key_of(ask.person)
    with lock:
        if not state["order"] or state["order"].get("runs"):
            raise No(409, "no order waits")
        number, state["order"] = state["order"]["number"], None
        save_state()
    records.tell("an order is withdrawn", who=ask.person, number=number)
    return {"withdrawn": number}


def wait_for(test, seconds, why):
    until = time.time() + seconds
    while time.time() < until:
        got = test()
        if got:
            return got
        time.sleep(0.5)
    raise No(504, why)


def run(order):
    begun, before, done, faults = time.time(), dict(state["traffic"]), [], []
    order["steps"] = done

    def did(what):
        done.append({"after": round(time.time() - begun, 1), "what": what})
        records.tell("move", number=order["number"], step=what)
        save_state()
    try:
        (lost if order["kind"] == "lost" else planned)(order["to"], did)
        state["site"] = order["to"]
        wait_for(lambda: sum(r["fails"] == 0 for r in reports.values()) >= 2, 60, "the outside checks still fail after the move")
        did("the outside checks can use the service")
    except (No, OSError, KeyError) as fault:
        faults.append(str(fault))
        if state["site"] != order["to"] and DATABASES.get(leader(cluster())) == state["site"]:
            traffic(**before)
        alert("a move stopped", number=order["number"], why=str(fault))
    note(MOVES, number=order["number"], to=order["to"], kind=order["kind"], why=order["why"], by=order["by"], approved=order["approved"], seconds=round(time.time() - begun, 1), steps=done, faults=faults)
    state["order"] = None
    save_state()


def lost(to, did):
    """The old site doesn't answer. Its lease has to end first, and it mustn't repair itself when it comes back."""
    ask = [n for n, site in DATABASES.items() if site == to]
    traffic()
    did("customers wait")
    wait_for(lambda: (view := cluster(ask)) and not leader(view), 45, "the old site still holds the lease, so it isn't lost. Order a planned move")
    did("the old lease has ended")
    call(f"{member(ask[0])}/config", "PATCH", {"postgresql": {"use_pg_rewind": False}}, PATRONI)
    state.update(repair="off", saved=None, merged=False)
    did("the old site can't repair itself")   # that would delete the bookings it took last
    call(f"{member(ask[0])}/failover", "POST", {"candidate": ask[0]}, PATRONI, timeout=60)
    wait_for(lambda: leader(cluster(ask)) in ask, 60, "the other database didn't take over")
    did("the database at the other site takes writes")
    traffic(**{to: 100})
    did("customers use the other site")


def planned(to, did):
    """Both sites are well. A small part of the traffic goes first, and the database moves in the middle."""
    here, view = state["site"], cluster()
    if state["repair"] == "off":
        raise No(409, f"{to} still has the data of before the last move. Save it, add what's missing and repair {to} first")
    if any(view.get(n, {}).get("state") not in ("streaming", "running") for n, site in DATABASES.items()):
        raise No(409, "one of the copies doesn't follow")
    for share in (5, 25):
        traffic(**{to: share, here: 100 - share})
        did(f"{share}% of the traffic goes to {to}")
        time.sleep(STAGE)
        if sum(r["fails"] > 0 for r in reports.values()) >= 2:
            raise No(503, f"the outside checks fail with {share}% at {to}")
    now = leader(cluster())
    if to == "south":   # its copy may be a moment behind, so the old leader stops first and sends the rest
        call(f"{member(now)}/failover", "POST", {"candidate": "south"}, PATRONI, timeout=60)
    else:
        step = wait_for(lambda: next((n for n, m in cluster().items() if m["role"] == "sync_standby" and DATABASES[n] == to), None), 30, f"no copy at {to} is fully in step")
        call(f"{member(now)}/switchover", "POST", {"leader": now, "candidate": step}, PATRONI, timeout=60)
    wait_for(lambda: DATABASES.get(leader(cluster())) == to, 60, "the database didn't move")
    did("the database at the other site takes writes")
    traffic(**{to: 100})
    did("customers use the other site")


ROWS = "select ref, lease, customer, nights, price, note, request, paid, at::text from bookings"


def old_rows():
    old = [n for n, site in DATABASES.items() if site != state["site"]]
    for name in old:
        try:
            with psycopg.connect(f"host=bookings-db-{name}.osa.test {database.TLS}", autocommit=True) as db:
                yield name, db.execute(ROWS).fetchall()
        except psycopg.Error as error:
            yield name, f"can't be read: {str(error).strip()[:120]}"


def save(ask):
    """Every booking that the old site has and the new one hasn't, written down before anything there is repaired."""
    if ask.person != "mei":
        raise No(403, "Mei saves the old data")
    if state["repair"] == "on":
        raise No(409, "no site waits for a repair")
    have, missing, read = {r[0] for r in database.writes(lambda db: db.execute("select ref from bookings").fetchall())}, {}, {}
    for name, rows in old_rows():
        read[name] = rows if isinstance(rows, str) else len(rows)
        if not isinstance(rows, str):
            missing |= {r[0]: r for r in rows if r[0] not in have}
    if all(isinstance(n, str) for n in read.values()):
        raise No(503, f"none of the old databases can be read yet: {read}")
    file = f"/state/saved-{int(time.time())}.json"
    keep(file, list(missing.values()))
    state.update(saved=file, merged=not missing)
    save_state()
    records.tell("the old data is saved", rows=read, missing=len(missing))
    return {"read": read, "bookings that only the old site has": len(missing), "examples": sorted(missing)[-3:]}


def merge(ask):
    """The service owner decides that the saved bookings count. Their numbers carry the old lease, so none of them clashes."""
    if ask.person != "ines":
        raise No(403, "Ines decides about the customers' bookings")
    if not state["saved"]:
        raise No(409, "nothing is saved yet")
    rows = load(state["saved"], [])

    def work(db):
        with db.cursor() as cursor:
            cursor.executemany("insert into bookings (ref, lease, customer, nights, price, note, request, paid, at) values (%s, %s, %s, %s, %s, %s, %s, %s, %s) on conflict do nothing", rows)
        return db.execute("select count(*) from bookings").fetchone()[0]
    total = database.writes(work)
    state["merged"] = True
    save_state()
    records.tell("the saved bookings are added", who=ask.person, rows=len(rows))
    return {"added": len(rows), "bookings now": total}


def started(name):
    try:
        return call(f"{member(name)}/patroni", timeout=3).get("postmaster_start_time")
    except (No, OSError):
        return None


def begin_copy(name):
    """Patroni stops what it is doing, once. If its own next job begins first, it answers that this one is in progress, and wants to be asked again."""
    until = time.time() + 30
    while True:
        try:
            return call(f"{member(name)}/reinitialize", "POST", {"force": True}, PATRONI, timeout=30)
        except No as no:
            if "already in progress" not in no.why or time.time() > until:
                raise
        time.sleep(1)


def repair(ask):
    """The old databases start again as fresh copies of the new one."""
    if ask.person != "mei":
        raise No(403, "Mei repairs the old site")
    if not state["saved"] or not state.get("merged"):
        raise No(409, "save the old data first, and let Ines add what is missing. A repair deletes it")
    old = [n for n, site in DATABASES.items() if site != state["site"]]
    before = {}
    for name in old:
        begin_copy(name)
        before[name] = started(name)   # read now, since Patroni may have started the old database again a moment ago
    # For a moment the list still says "streaming" of the database that is about to be deleted, so its start time has to be a new one
    wait_for(lambda: all(started(n) not in (None, before[n]) and cluster().get(n, {}).get("state") == "streaming" for n in old), 90, "a copy doesn't follow yet")
    call(f"{member(leader(cluster()))}/config", "PATCH", {"postgresql": {"use_pg_rewind": True}}, PATRONI)
    state.update(repair="on", saved=None)
    save_state()
    records.tell("the old site is repaired", databases=old)
    return {"repaired": old}


def fault(ask):
    """What a move or a rehearsal showed, and how it was mended. It joins the record of that move."""
    if ask.person not in ("mei", "ines"):
        raise No(403, "Mei and Ines keep the record")
    moves = [json.loads(line) for line in MOVES.read_text().splitlines()]
    one = next(m for m in moves if m["number"] == int(ask.body["number"]))
    one.setdefault("found", []).append({"what": ask.body["what"], "fix": ask.body["fix"], "by": ask.person})
    MOVES.write_text("".join(json.dumps(m) + "\n" for m in moves))
    return one


def status(ask):
    view = current["view"]
    return {"site": state["site"], "traffic": state["traffic"], "databases": {n: f"{m['role']}, {m['state']}, lease {m.get('timeline')}" for n, m in view.items()}, "seconds behind": {n: round(max(0, time.time() - t - 2.5)) for n, t in current["copied"].items()},
            "outside checks": {c: "good" if not r["fails"] else f"{r['fails']} failures: {r['why']}" for c, r in sorted(reports.items())}, "automatic repair": state["repair"], "order": state["order"], "next number": state["number"] + 1}


def moves(ask):
    return [json.loads(line) for line in MOVES.read_text().splitlines()][-5:] if MOVES.exists() else []


ROUTES = {("GET", "/status"): status, ("GET", "/moves"): moves, ("POST", "/orders"): ask_for, ("POST", "/approve"): approve, ("POST", "/withdraw"): withdraw, ("POST", "/save"): save, ("POST", "/merge"): merge, ("POST", "/repair"): repair, ("POST", "/faults"): fault}


def answer(ask):
    if not ask.person or (ask.method, ask.path) not in ROUTES or ask.person.removesuffix("-critical") not in TELL:
        raise No(403, "failover control answers the people who run the service")
    return ROUTES[ask.method, ask.path](ask)


if __name__ == "__main__":
    if (state["order"] or {}).get("runs"):   # this program stopped in the middle of a move, so a person has to look
        note(MOVES, **{k: state["order"].get(k) for k in ("number", "to", "kind", "why", "by", "approved")}, seconds=None, steps=state["order"].get("steps"), faults=["failover control restarted in the middle"])
        state["order"] = None
        save_state()
    threading.Thread(target=watch, daemon=True).start()
    threading.Thread(target=serve, args=(report,), kwargs={"port": 8444}, daemon=True).start()
    print("failover control is ready", flush=True)
    serve(answer)
