"""
The orders API behind the gateway. It takes calls from the gateway's certificate alone, each with a statement that the gateway signed for that call: who is calling,
through which client, and with which values. orders.py, whose tests run in the build, decides the rest. Every call out goes through the proxy.
"""

import json
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pg8000.native

import orders
from common import PAIR, No, keep, keep_fresh, note, serve
from keycloak import unpacked
from payroll import key
from tokens import fits

LOG, ME, used, lock = "/evidence/service.jsonl", "orders-api", {}, threading.Lock()
CONTRACT, held = Path("/state/contract.json"), {}   # handed over by the program that keeps the approved one
SUPPLIERS = ssl.create_default_context(cafile="/lab/ca.pem")


class Straight(urllib.request.HTTPRedirectHandler):
    """A supplier that sends us elsewhere gets no second call."""

    def redirect_request(self, *_):
        return None


class Outside:
    """The only way out: through the proxy, for a few seconds, for so many bytes, and of one kind."""

    way = urllib.request.build_opener(urllib.request.ProxyHandler({"http": "http://egress-proxy.osa.test:3128", "https": "http://egress-proxy.osa.test:3128"}), urllib.request.HTTPSHandler(context=SUPPLIERS), Straight)

    def fetch(self, address, most, kind, supplier=None):
        """`supplier` names the key to show. Without it no key goes out, since the address came from a caller."""
        begun, data, head = time.time(), b"", {"User-Agent": "orders-api", "Accept": kind}
        if supplier:
            head["Authorization"] = "Bearer " + Path(f"/keys/{supplier}").read_text().strip()
        try:
            with self.way.open(urllib.request.Request(address, headers=head), timeout=5) as got:
                if got.headers.get_content_type() != kind:
                    raise orders.No(502, f"the answer is {got.headers.get_content_type()}, and {kind} was asked for")
                while part := got.read1(4096):   # what has arrived so far. read() would wait for all 4096, and a supplier that sends one byte a second would beat the clock below
                    data += part
                    if len(data) > most:
                        raise orders.No(502, f"the answer is larger than {most} bytes")
                    if time.time() - begun > 8:
                        raise orders.No(502, "the answer takes too long")
        except urllib.error.HTTPError as error:
            raise orders.No(502, f"the way out answered {error.code}") from None
        except (urllib.error.URLError, socket.timeout, ssl.SSLError, OSError, ValueError) as error:
            raise orders.No(502, f"no answer: {type(error).__name__} {getattr(error, 'reason', '')}"[:160]) from None
        return data


def vouched(call):
    """The gateway's statement, good for this service, this operation, now and once."""
    try:
        head, claims, signature = call.headers["Txn-Token"].split(".")
        kind, said, raw = json.loads(unpacked(head)), json.loads(unpacked(claims)), unpacked(signature)
        good = (kind["typ"], kind["alg"]) == ("txntoken+jwt", "ES384") and len(raw) == 96 and fits(f"{head}.{claims}", raw, *key("/lab/statement.pub"))
    except (AttributeError, KeyError, TypeError, ValueError):
        raise No(403, "this call has no statement from the gateway") from None
    if not good:
        raise No(403, "the gateway didn't sign this statement")
    if said["aud"] != "osa.test" or said["tctx"]["service"] != ME or f"/{said['scope']}" != call.path:
        raise No(403, "the statement is for another call")
    if not said["iat"] - 10 <= time.time() < said["exp"]:
        raise No(403, "the statement has run out")
    with lock:
        for old in [t for t, until in used.items() if until < time.time()]:
            del used[old]
        if said["txn"] in used:
            raise No(403, "the statement was used before")
        used[said["txn"]] = said["exp"] + 20
    return said


def database():
    context = ssl.create_default_context(cafile="/lab/ca.pem")
    context.load_cert_chain(*PAIR)
    return pg8000.native.Connection("orders", host="api-db.osa.test", database="orders", ssl_context=context, timeout=10)


def contract(call):
    if call.program != "api-config":
        raise No(403, "the contract comes from the program that keeps the approved one")
    if call.method == "POST":
        for one in call.body["paths"].values():
            if gone := [o["operationId"] for o in one.values() if isinstance(o, dict) and o["operationId"] not in orders.OPERATIONS]:
                raise No(409, f"this service has no code for {gone[0]}")
        keep(CONTRACT, call.body)
        held.clear()
        held.update(call.body)
    return held


def answer(call):
    if call.path == "/contract":
        return contract(call)
    said = {}
    try:
        if call.program != "api" or call.method != "POST":
            raise No(403, "this service takes calls from the API gateway alone")
        said = vouched(call)
        with database() as db:
            got = orders.answer(held, db, said, call.body, Outside())
    except (No, orders.No) as no:
        note(LOG, txn=said.get("txn"), by=call.program or call.person or "nobody", client=said.get("tctx", {}).get("client"), who=said.get("sub"), operation=said.get("scope", call.path), given=said.get("tctx", {}).get("given"),
             source=call.address, answer=no.code, why=no.why)
        raise No(no.code, no.why) from None
    except Exception as error:   # noqa: BLE001  a fault of ours. Its text can hold a value from the database, so the record gets the kind alone
        note(LOG, txn=said.get("txn"), by=call.program, client=said.get("tctx", {}).get("client"), who=said.get("sub"), operation=said.get("scope", call.path), source=call.address, answer=500, why=f"a fault: {type(error).__name__}")
        raise No(500, f"a fault in the service: {type(error).__name__}") from None
    note(LOG, txn=said["txn"], by=call.program, client=said["tctx"]["client"], who=said["sub"], operation=said["scope"], given=said["tctx"]["given"], source=call.address, answer=200)
    return got


if __name__ == "__main__":
    keep_fresh()
    held.update(json.loads(CONTRACT.read_text()) if CONTRACT.exists() else {"paths": {}})
    print("orders-api is ready", flush=True)
    serve(answer, callers="/lab/identity-root.pem", known=None)
