"""What the programs of the AI workspace share: the score, the masks, the marks and the checks. All of it is ordinary code."""

import hashlib
import json
import re

LEVELS = {"informational": 0, "low": 5, "medium": 20, "high": 45, "critical": 65}
KEY = r"(pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key)"
SECRET = re.compile(rf"(?i)\b{KEY}\s*[=:]\s*\S+|(?<!\S)--?{KEY}\s+\S+|\bBearer\s+\S+|\b(?=[A-Za-z+/_]*\d)[A-Za-z0-9+/_]{{32,}}={{0,2}}")
MAIL = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")
CVE, RECORD, TECHNIQUE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I), re.compile(r"\b(?:A\d+|[0-9a-f]{12})\b"), re.compile(r"^T\d{4}(?:\.\d{3})?$")
VERDICTS = ["attack", "suspicious", "harmless", "unsure"]
SCHEMA = {"type": "object", "additionalProperties": False, "required": ["summary", "verdict", "claims", "techniques", "search", "propose"], "properties": {
    "summary": {"type": "string", "maxLength": 500}, "verdict": {"enum": VERDICTS},
    "claims": {"type": "array", "maxItems": 4, "items": {"type": "object", "additionalProperties": False, "required": ["text", "record"], "properties": {"text": {"type": "string", "maxLength": 200}, "record": {"type": "string", "maxLength": 12}}}},
    "techniques": {"type": "array", "maxItems": 3, "items": {"type": "string", "maxLength": 9}}, "search": {"type": "string", "maxLength": 60},
    "propose": {"type": "object", "additionalProperties": False, "required": ["action", "machine", "reason", "record"], "properties": {
        "action": {"enum": ["none", "isolate", "isolate-segment"]}, "machine": {"type": "string", "maxLength": 30}, "reason": {"type": "string", "maxLength": 200}, "record": {"type": "string", "maxLength": 12}}}}}


def canonical(what):
    """The same bytes for the same content, so that a signature or a hash can be made over it."""
    return json.dumps(what, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def record_id(record):
    """A short name for one record, made from the record itself. Whoever changes the record changes its name."""
    return hashlib.sha256("|".join(str(record.get(k, "")) for k in ("host", "program", "message")).encode() + record.get("time", "")[:19].encode()).hexdigest()[:12]


def score(alert, content):
    """How likely an alert is an attack, from its facts. The words in its message never count, since an attacker can write those."""
    s = content["score"]
    points = LEVELS.get(alert["level"], 20) + s["title"].get(alert["title"], 0) + (s["vital"] if alert.get("vital") else 0) + s["flaw"] * len(alert.get("open flaws") or [])
    points += s["administrator"] * any(str(v).startswith("administrator") for v in (alert.get("accounts") or {}).values()) + s["linked"] * min(len(alert.get("linked") or []), 3) + (s["planned"] if alert.get("planned") else 0)
    return max(0, min(100, points))


def closed(alert, content):
    """An alert is closed when its score is below the limit, or when an approved rule keeps its kind quiet on that machine."""
    quiet = any(q["title"] == alert["title"] and q["machine"] == alert["machine"] for q in content["suppress"])
    return score(alert, content) < content["close below"] or quiet


class Masks:
    """Names, mail addresses and secrets leave the text before a model sees it. The names come back in the answer, for the analyst only."""

    def __init__(self, people):
        self.people, self.known = {p: re.compile(rf"\b{re.escape(p)}\b", re.I) for p in people}, {}

    def on(self, text):
        text = SECRET.sub(lambda m: f"{m[1] or m[2]}=[secret]" if m[1] or m[2] else "[secret]", MAIL.sub("[mail address]", text))
        for name, find in self.people.items():
            if find.search(text):
                text = find.sub(self.known.setdefault(name, f"person-{len(self.known) + 1}"), text)
        return text

    def off(self, text):
        for name, mask in self.known.items():
            text = re.sub(rf"\b{mask}\b", name, text)
        return text


def marked(name, record, masks, nonce, longest):
    """One record as data: its length capped, its control characters and brackets escaped, between marks that nobody outside can guess."""
    fields = {k: masks.on(str(v))[:longest] for k, v in record.items() if k in ("time", "host", "program", "message", "machine", "title", "level", "kind", "vital", "owner", "accounts", "open flaws") and v not in (None, "", [], {})}
    return f"<data-{nonce} record=\"{name}\">" + json.dumps(fields, ensure_ascii=True).replace("<", "\\u003c").replace(">", "\\u003e") + f"</data-{nonce}>"


def fits(answer):
    """The form that an answer must have. A model can be told to keep to it, and this checks that it did."""
    def ok(value, form):
        if "enum" in form:
            return value in form["enum"]
        kind = {"object": dict, "array": list, "string": str}[form["type"]]
        if not isinstance(value, kind):
            return False
        if kind is dict:
            return set(value) == set(form["properties"]) and all(ok(value[k], f) for k, f in form["properties"].items())
        return len(value) <= form["maxItems"] and all(ok(v, form["items"]) for v in value) if kind is list else len(value) <= form["maxLength"]
    return ok(answer, SCHEMA)


TECHNIQUE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


def checked(answer, records, lookups):
    """Each claim has to name a record that is there. A technique or a CVE number has to stand in the list. What doesn't is taken out, and the analyst sees what it was."""
    removed = [f"not found: record {c['record']}, for \"{c['text'][:80]}\"" for c in answer["claims"] if c["record"] not in records]
    claims = [c for c in answer["claims"] if c["record"] in records]
    techniques = [t for t in answer["techniques"] if t in lookups["techniques"]]
    text = " ".join([answer["summary"], *(c["text"] for c in claims)])
    removed += [f"not found: technique {t}" for t in sorted({*answer["techniques"], *TECHNIQUE.findall(text)} - set(lookups["techniques"]))]
    known = lambda words: TECHNIQUE.sub(lambda m: m[0] if m[0] in lookups["techniques"] else "[a technique that isn't in the list]", words)
    claims = [{**c, "text": known(c["text"])} for c in claims]
    unknown = sorted({c.upper() for c in CVE.findall(text)} - set(lookups["cves"]))
    removed += [f"not found: {c}" for c in unknown]
    summary = known(answer["summary"]) if claims and not unknown else "No answer that the records support. Read the original."
    return {"summary": summary, "verdict": answer["verdict"] if claims and not unknown else "unsure", "claims": [] if unknown else claims, "techniques": [f"{t} {lookups['techniques'][t]}" for t in techniques], "removed": removed}
