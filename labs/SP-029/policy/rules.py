"""
The rules of the access policy. The build tries them on every change, and the decision point runs this same file. The question has the form of AuthZEN's
Authorization API 1.0. Whatever the rules don't allow is refused.
"""

FRESH = 300   # seconds: how long ago a sign-in may be and still count as fresh


def no(why, **more):
    return {"decision": False, "context": {"reason": why, **more}}


def listed(names, who, roles):
    return who in names or any(f"role:{r}" in names for r in roles)


def evaluate(policy, question, devices, now):
    """`devices` is what device management says: whose computer it is, whether it was given up for lost, and the last report on its health."""
    who, said = question["subject"]["id"], question["subject"].get("properties", {})
    app, action, seen = question["resource"]["id"], question["action"]["name"], question.get("context", {}).get("device") or {}
    rule = policy["applications"].get(app)
    if not rule:
        return no("no rule names this application")
    if action not in ("read", "change") or not listed(rule[action], who, said.get("roles", [])):
        return no(f"{who} isn't on the list of {app} for {action}")
    level = policy["levels"][rule["level"]]
    if said.get("method") not in level["signin"]:
        return no("this way to sign in doesn't open the application", needs="a fresh sign-in")   # on the first day a session may have begun with the code for a new passkey
    device = devices.get(seen.get("id"))
    if not device or device["serial"] != seen.get("serial") or device.get("lost"):
        return no("this computer isn't in the inventory")
    if device["owner"] != who:
        return no("this computer belongs to somebody else")
    report = device.get("report") or {}
    if device.get("risk") == "high":
        return no("this computer is marked as infected")
    if level["report minutes"]:
        if not report:
            return no("this computer has sent no report on its health")
        if now - report["at"] > level["report minutes"] * 60:
            return no(f"this computer's last report is {int(now - report['at']) // 60} minutes old")
        if missing := [k for k in ("patched", "encrypted", "watched") if report.get(k) is not True]:
            return no("this computer isn't " + ", ".join(missing))
    if device.get("risk", "low") != "low" and level["medium risk"] != "yes" and now - said.get("signed_in", 0) > FRESH:
        return no("the risk on this computer has gone up", needs="a fresh sign-in")
    return {"decision": True, "context": {"reason": f"{app} is open to {who} for {action}", "seconds": rule.get("seconds", level["seconds"]), "holds": rule["holds"]}}
