"""
The build's tests. They read the contract, and try each operation as everybody who may not use it: a stranger to the record, another role, another client and a
program without a person. A new operation has to say here what a good call looks like, or the build fails.
"""

import json
import sqlite3
import sys
import unittest

import orders

CONTRACT = json.load(open("openapi.json"))
GOOD = {"listOrders": ({}, {}), "readOrder": ({"order": 1}, {}), "placeOrder": ({}, {"product": "tea", "quantity": 1, "deliver_to": "Lea"}), "refundOrder": ({"order": 1}, {}), "markSent": ({"order": 1}, {"parcel": "PARCEL01"}),
        "addPicture": ({"order": 1}, {"address": "https://supplier.labs.test:8443/pictures/1"}), "readRate": ({"currency": "CHF"}, {})}


class Database:
    """The same queries on a small database in memory. `:name` means the same there."""

    def __init__(self):
        self.link, self.columns = sqlite3.connect(":memory:"), []
        self.link.executescript("""CREATE TABLE product (name text, price int); INSERT INTO product VALUES ('tea', 240);
            CREATE TABLE purchase (id integer PRIMARY KEY, customer text, product text, quantity int, total int, state text DEFAULT 'new', deliver_to text, note text, parcel text, margin int DEFAULT 12);
            CREATE TABLE picture (purchase int, data blob); CREATE TABLE used (who text, operation text, day date, times int DEFAULT 1, PRIMARY KEY (who, operation, day));
            INSERT INTO purchase (customer, product, quantity, total, deliver_to) VALUES ('lea', 'tea', 1, 240, 'Lea'), ('milo', 'tea', 2, 480, 'Milo');""")

    def run(self, query, **values):
        got = self.link.execute(query.replace("AS order,", 'AS "order",'), {k: str(v) if k == "today" else v for k, v in values.items()})
        self.columns = [{"name": c[0]} for c in got.description or ()]
        return [list(r) for r in got.fetchall()]


class Outside:
    def __init__(self, said=b'{"rate": 0.94}'):
        self.said = said

    def fetch(self, address, most, kind, supplier=None):
        return self.said


def said(operation, who="lea", client="shop-app", roles=("customer",), person=True, given=None):
    return {"scope": operation, "sub": who, "tctx": {"service": "orders-api", "client": client, "person": person, "roles": list(roles), "given": GOOD[operation][0] if given is None else given}}


def call(operation, db=None, out=None, body=None, **how):
    return orders.answer(CONTRACT, db or Database(), said(operation, **how), GOOD[operation][1] if body is None else body, out or Outside())


OPERATIONS = {one["operationId"]: one for path in CONTRACT["paths"].values() for one in path.values() if isinstance(one, dict)}


class Contract(unittest.TestCase):
    def refused(self, code, operation, **how):
        with self.assertRaises(orders.No, msg=f"{operation} {how}") as no:
            call(operation, **how)
        self.assertEqual(no.exception.code, code, f"{operation} {how}: {no.exception.why}")

    def good(self, name, rule):
        return {"roles": rule.get("roles", [])[:1], "client": rule.get("clients", ["shop-app"])[0], "person": "roles" in rule}

    def test_every_operation_has_code_a_rule_and_a_good_call(self):
        self.assertEqual(set(OPERATIONS), set(orders.OPERATIONS))
        self.assertEqual(set(OPERATIONS), set(GOOD))
        for name, one in OPERATIONS.items():
            self.assertTrue(one["x-rule"].get("roles") or one["x-rule"].get("clients"), f"{name} names nobody")
            self.assertIn(one["x-rule"].get("record"), ("own", "any", "none"), name)
            self.assertIsInstance(call(name, **self.good(name, one["x-rule"])), dict)

    def test_a_customer_touches_only_their_own_records(self):
        """The other tests take the contract's word for who may do what. This one holds the contract itself to a rule."""
        for name, one in OPERATIONS.items():
            if "customer" in one["x-rule"].get("roles", []):
                self.assertIn(one["x-rule"]["record"], ("own", "none"), f"{name} gives a customer everybody's records")

    def test_nobody_without_the_role_or_the_client(self):
        for name, one in OPERATIONS.items():
            rule = one["x-rule"]
            if "roles" in rule:
                self.refused(403, name, roles=[])
                self.refused(403, name, roles=[r for r in ("customer", "service-desk", "admin") if r not in rule["roles"]])
                self.refused(403, name, roles=rule["roles"], person=False)
            if "clients" in rule:
                self.refused(403, name, client="shop-app", roles=["service-desk"])

    def test_a_record_opens_for_its_owner_alone(self):
        for name, one in OPERATIONS.items():
            if one["x-rule"]["record"] == "own" and "order" in GOOD[name][0]:
                self.refused(404, name, who="milo")
        self.assertEqual([o["deliver_to"] for o in call("listOrders", who="milo")["orders"]], ["Milo"])

    def test_a_reply_has_the_fields_of_the_contract(self):
        for name, one in OPERATIONS.items():
            schema = one["responses"]["200"]["content"]["application/json"]["schema"]
            schema = CONTRACT["components"]["schemas"][schema["$ref"].rsplit("/", 1)[1]] if "$ref" in schema else schema
            got = call(name, **self.good(name, one["x-rule"]))
            self.assertLessEqual(set(got), set(schema["properties"]), name)
            for order in got.get("orders", []):
                self.assertLessEqual(set(order), set(CONTRACT["components"]["schemas"]["Order"]["properties"]), name)

    def test_a_day_has_an_end(self):
        db = Database()
        for _ in range(OPERATIONS["placeOrder"]["x-rule"]["day"]):
            call("placeOrder", db)
        self.refused(429, "placeOrder", db=db)
        call("placeOrder", db, who="milo")

    def test_sql_in_a_field_stays_text(self):
        db, text = Database(), "x'); DROP TABLE purchase; --"
        self.assertEqual(call("placeOrder", db, body={"product": "tea", "quantity": 1, "deliver_to": text, "note": text})["note"], text)
        self.assertEqual(len(call("listOrders", db)["orders"]), 2)

    def test_a_supplier_can_be_wrong(self):
        for bad in (b"", b"[]", b"{}", b'{"rate": "0.94"}', b'{"rate": -1}', b'{"rate": true}', b'{"rate": 1e9}', b"<html>"):
            self.refused(502, "readRate", out=Outside(bad))


if __name__ == "__main__":
    unittest.main(verbosity=1, argv=[sys.argv[0]])
