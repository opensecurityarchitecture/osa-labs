"""Tries the access policy: what has to be refused, whoever wrote the change. The build runs it on a clean machine, and the decision point runs it again before it takes a policy."""

import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from rules import evaluate  # noqa: E402

POLICY, NOW = json.loads((HERE / "policy.json").read_text()), 1_800_000_000
PEOPLE = ("ana", "ravi", "mei", "omar", "noor", "ines", "paul", "hana", "dora", "idris")
APPS = POLICY["applications"]


def device(owner="ana", **more):
    return {"owner": owner, "serial": "01", "risk": "low", "report": {"at": NOW - 60, "patched": True, "encrypted": True, "watched": True}, **more}


def ask(app, who, action="read", roles=("staff",), method="passkey", signed_in=NOW - 60, seen=True, **about):
    question = {"subject": {"type": "user", "id": who, "properties": {"roles": list(roles), "method": method, **({} if signed_in is None else {"signed_in": signed_in})}}, "action": {"name": action},
                "resource": {"type": "application", "id": app}, "context": {"device": {"id": "one", "serial": "01"} if seen else None, "address": "10.77.70.130"}}
    return evaluate(POLICY, question, {"one": device(**{"owner": who, **about})}, NOW)


def someone(app, action="read"):
    """Somebody whom the policy names for this, or None."""
    names = APPS[app][action]
    return next((w for w in PEOPLE if w in names), PEOPLE[0] if "role:staff" in names else None)


class Policy(unittest.TestCase):
    def refused(self, *args, says="", **how):
        got = ask(*args, **how)
        self.assertFalse(got["decision"], (args, how, got))
        self.assertIn(says, got["context"]["reason"])

    def each(self):
        for app in APPS:
            for action in ("read", "change"):
                if who := someone(app, action):
                    yield app, who, action

    def test_the_policy_lets_somebody_in(self):   # or the refusals below would prove nothing
        for app, who, action in self.each():
            self.assertTrue(ask(app, who, action)["decision"], (app, who, action))

    def test_whatever_no_rule_names_is_refused(self):
        self.refused("payroll", "ana")
        for app in APPS:
            self.refused(app, someone(app) or "ana", "delete")

    def test_a_stranger_gets_nothing(self):
        for app in APPS:
            for action in ("read", "change"):
                self.refused(app, "stranger", action, roles=())

    def test_a_right_to_read_is_no_right_to_change(self):
        tried = 0
        for app, rule in APPS.items():
            for who in PEOPLE:
                if ask(app, who)["decision"] and who not in rule["change"] and "role:staff" not in rule["change"]:
                    self.refused(app, who, "change", says="isn't on the list")
                    tried += 1
        self.assertTrue(tried, "nobody in this policy may read without changing, so this test tried nothing")

    def test_confidential_applications_name_their_people(self):
        for app, rule in APPS.items():
            if rule["holds"] == "confidential":
                self.assertEqual(rule["level"], "sensitive", f"{app} holds confidential data at the basic level")
                for action in ("read", "change"):
                    self.refused(app, "stranger", action, roles=("staff", "contractor"))
                    self.assertLessEqual(len(rule[action]), 5, f"{app} names more people than five for {action}")

    def test_every_application_has_an_owner(self):
        for app, rule in APPS.items():
            self.assertIn(rule.get("owner"), PEOPLE, f"{app} has no owner")

    def test_no_managed_computer_no_access(self):
        for app, who, action in self.each():
            self.refused(app, who, action, seen=False)
            self.refused(app, who, action, owner="somebody else")
            self.refused(app, who, action, lost=True)
            self.refused(app, who, action, serial="02")

    def test_an_infected_computer_opens_nothing(self):
        for app, who, action in self.each():
            self.refused(app, who, action, risk="high", says="infected")

    def test_a_sensitive_application_wants_a_healthy_computer(self):
        good = {"at": NOW - 60, "patched": True, "encrypted": True, "watched": True}
        for app, who, action in self.each():
            if APPS[app]["level"] == "sensitive":
                for report in (None, {**good, "at": NOW - 3601}, {**good, "watched": False}, {**good, "encrypted": False}, {**good, "patched": "yes"}):
                    self.refused(app, who, action, report=report)
                for signed_in in (NOW - 3600, 0, None):   # an hour ago, or at a time that the question leaves out
                    self.assertEqual(ask(app, who, action, risk="medium", signed_in=signed_in)["context"].get("needs"), "a fresh sign-in")

    def test_only_a_passkey_opens_an_application(self):
        for app, who, action in self.each():
            for method in ("password", "sms", "device code", None):
                self.refused(app, who, action, method=method)
        self.assertEqual(ask("news", "ana", method=None)["context"].get("needs"), "a fresh sign-in")   # the gateway asks for the passkey then

    def test_a_grant_is_short(self):
        for app, who, action in self.each():
            self.assertLessEqual(ask(app, who, action)["context"]["seconds"], 900, f"a grant for {app} lasts longer than 15 minutes")
        self.assertLessEqual(POLICY["emergency"]["seconds"], 900)

    def test_the_emergency_way_is_narrow(self):
        way = POLICY["emergency"]
        self.assertGreaterEqual(len(set(way["accounts"])), 2, "one emergency account can be lost")
        self.assertFalse(set(way["accounts"]) & set(PEOPLE), "an emergency account belongs to nobody's daily work")
        self.assertTrue(way["devices"], "no computer is named for the emergency way")
        for app in way["applications"]:
            self.assertNotEqual(APPS[app]["holds"], "confidential", f"{app} holds confidential data")
        self.assertLessEqual(len(way["applications"]), 2)


if __name__ == "__main__":
    unittest.main(verbosity=1, argv=[sys.argv[0]])
