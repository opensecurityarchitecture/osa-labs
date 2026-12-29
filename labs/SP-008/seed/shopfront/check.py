"""What the build checks before it tests: the source against a few rules, the threat model against the routes, and the components against the advisories.

usage: check.py [advisories.json]"""

import ast
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).parent
RUNS = {"eval", "exec", "compile", "__import__", "system", "popen", "Popen", "check_output"}


def source(path):
    """Text built into a query, code made from text, and a shell. These three stand for the rules of a scanner."""
    for node in ast.walk(ast.parse(path.read_text(), str(path))):
        if isinstance(node, ast.Call):
            name = getattr(node.func, "attr", getattr(node.func, "id", ""))
            if name == "run" and node.args and not isinstance(node.args[0], ast.Constant):
                yield f"{path.name}:{node.lineno} builds a query from text. Give the values as :names"
            if name in RUNS and not (name == "compile" and getattr(getattr(node.func, "value", None), "id", "") == "re"):
                yield f"{path.name}:{node.lineno} calls {name}"


def threats(model, routes):
    """Every route is named by at least one threat, so a new one makes somebody think about it first."""
    covered = {r for t in model["threats"] for r in t["routes"]}
    yield from (f"the threat model says nothing about {route}" for route in routes if route not in covered)
    yield from (f"the threat model names {route}, and the shop has no such route" for route in sorted(covered) if route not in routes)
    yield from (f"{t['id']} has no {field}" for t in model["threats"] for field in ("decision", "by", "date") if not t.get(field))


def components(lock, advisories):
    for name, version in re.findall(r"^([a-z0-9-]+)==(\S+)", lock, re.M):
        for a in advisories:
            if a["component"] == name and version in a["versions"]:
                yield f"{name} {version} has a known flaw: {a['id']}, {a['summary']}"


if __name__ == "__main__":
    import shopfront
    routes = [f"{method} {pattern}" for method, pattern in shopfront.ROUTES]
    known = json.loads(Path(sys.argv[1]).read_text()) if sys.argv[1:] else []
    found = [*source(HERE / "shopfront.py"), *threats(json.loads((HERE / "threat-model.json").read_text()), routes), *components((HERE / "requirements.lock").read_text(), known)]
    print("\n".join(f"FOUND {f}" for f in found) or f"{len(routes)} routes, and nothing found")
    sys.exit(bool(found))
