"""
What the orders API does for a call. The contract says who may use an operation and whose record it touches, and this file holds each call to it. The caller's name
and the values come from the gateway's signed statement and are given to the database as values, never as part of a query.
"""

import datetime
import json


class No(Exception):
    def __init__(self, code, why):
        super().__init__(why)
        self.code, self.why = code, why


FIELDS = "id AS order, product, quantity, total, state, deliver_to, note"   # a new column in the table stays inside until somebody adds it here and in the contract


def rows(db, query, **values):
    got = db.run(query, **values)
    return [dict(zip([c["name"] for c in db.columns], row)) for row in got]


def tidy(order):
    return {k: v for k, v in order.items() if v is not None}


def theirs(db, who, number):
    """One order of this person. Somebody else's order and a missing one look the same from outside, and differ in the record."""
    found = rows(db, f"SELECT {FIELDS} FROM purchase WHERE id = :number AND customer = :who", number=number, who=who)
    if found:
        return found[0]
    other = db.run("SELECT count(*) FROM purchase WHERE id = :number", number=number)[0][0]
    raise No(404, f"order {number} belongs to somebody else" if other else f"there is no order {number}")


def listOrders(db, who, given, body, out):
    return {"orders": [tidy(o) for o in rows(db, f"SELECT {FIELDS} FROM purchase WHERE customer = :who ORDER BY id DESC LIMIT :many", who=who, many=given.get("limit", 20))]}


def readOrder(db, who, given, body, out):
    return tidy(theirs(db, who, given["order"]))


def placeOrder(db, who, given, body, out):
    price = db.run("SELECT price FROM product WHERE name = :name", name=body["product"])
    if not price:
        raise No(400, "there is no such product")
    made = rows(db, f"INSERT INTO purchase (customer, product, quantity, total, deliver_to, note) VALUES (:who, :product, :quantity, :total, :deliver_to, :note) RETURNING {FIELDS}",
                who=who, product=body["product"], quantity=body["quantity"], total=price[0][0] * body["quantity"], deliver_to=body["deliver_to"], note=body.get("note"))
    return tidy(made[0])


def refundOrder(db, who, given, body, out):
    return changed(db, given["order"], "refunded")


def markSent(db, who, given, body, out):
    changed(db, given["order"], "sent", body["parcel"])
    return {"order": given["order"], "state": "sent", "parcel": body["parcel"]}


def changed(db, number, state, parcel=None):
    got = rows(db, f"UPDATE purchase SET state = :state, parcel = coalesce(:parcel, parcel) WHERE id = :number RETURNING {FIELDS}", state=state, parcel=parcel, number=number)
    if not got:
        raise No(404, f"there is no order {number}")
    return tidy(got[0])


def addPicture(db, who, given, body, out):
    theirs(db, who, given["order"])
    data = out.fetch(body["address"], 65536, "image/png")
    db.run("INSERT INTO picture (purchase, data) VALUES (:number, :data)", number=given["order"], data=data)
    return {"kept": len(data)}


def readRate(db, who, given, body, out):
    """A supplier's answer gets the same care as a customer's question: its size, its time and its fields are checked."""
    said = out.fetch(f"https://supplier.labs.test:8443/rates/{given['currency']}", 2048, "application/json", "supplier")
    try:
        rate = json.loads(said)["rate"]
    except (ValueError, KeyError, TypeError):
        raise No(502, "the supplier's answer has another form") from None
    if isinstance(rate, bool) or not isinstance(rate, (int, float)) or not 0 < rate < 1000:
        raise No(502, "the supplier's rate isn't a rate")
    return {"currency": given["currency"], "rate": rate}


OPERATIONS = {f.__name__: f for f in (listOrders, readOrder, placeOrder, refundOrder, markSent, addPicture, readRate)}


def rule_of(contract, operation):
    for path in contract["paths"].values():
        for one in path.values():
            if isinstance(one, dict) and one.get("operationId") == operation:
                return one["x-rule"]
    raise No(403, "the contract has no such operation")


def answer(contract, db, said, body, out=None):
    """One call. What the contract doesn't allow is refused, and so is an operation without a rule."""
    rule, context = rule_of(contract, said["scope"]), said["tctx"]
    if not rule.get("roles") and not rule.get("clients"):
        raise No(403, "the contract names nobody for this operation")
    if "clients" in rule and context["client"] not in rule["clients"]:
        raise No(403, f"{context['client']} may not call {said['scope']}")
    if "roles" in rule and not (context["person"] and set(context["roles"]) & set(rule["roles"])):
        raise No(403, f"{said['sub']} has no role for {said['scope']}")
    if "day" in rule:
        today = datetime.datetime.now(datetime.timezone.utc).date()
        used = db.run("INSERT INTO used (who, operation, day) VALUES (:who, :operation, :today) ON CONFLICT (who, operation, day) DO UPDATE SET times = used.times + 1 RETURNING times",
                      who=said["sub"], operation=said["scope"], today=today)[0][0]
        if used > rule["day"]:
            raise No(429, f"{said['sub']} has used {said['scope']} {used} times today, and the contract allows {rule['day']}")
    return OPERATIONS[said["scope"]](db, said["sub"], context["given"], body, out)
