"""Collects a lab's checks and writes its results.json. A step counts as tested in full when nothing waits."""

import json
import os
import re
import time
from pathlib import Path

LAB = Path(os.environ.get("LAB_HOME", Path.home() / ".osa-labs"))
OUT, TOOK = [], {}


def record(step, what, ok, got, control=None):
    """control: the same probe where it should succeed. A refusal proves little if the probe could never have worked."""
    got = re.sub(r"\s+", " ", str(got))[:230]
    OUT.append({"step": step, "test": what, "pass": bool(ok) and (control is None or bool(control)), "control": None if control is None else bool(control), "got": got})


def guarded(test):
    start = time.time()
    try:
        test()
    except Exception as error:
        record(test.__name__, "the test itself failed", False, f"{type(error).__name__} {error}")
    TOOK[test.__name__] = round(time.time() - start)


def places(lab):
    """The evidence folder has the last run. The lab's own results.json, which its README shows, is what it reaches with only the labs that it needs."""
    current, needed, more = LAB / "current", set(), {lab.name}
    while more:
        needed |= more
        files = [lab.parent / name / "uses.txt" for name in more]
        more = {line.split()[0] for f in files if f.exists() for line in f.read_text().splitlines()} - needed
    alone = not current.exists() or set(current.read_text().split()) <= needed
    return [LAB / "evidence" / f"results-{lab.name}.json"] + [lab / "results.json"] * (alone or not (lab / "results.json").exists())


def finish(lab, steps, versions, begun):
    """steps: (id, name, what still waits). Returns the exit code."""
    listed = []
    for ident, does, waits in steps:
        checks = [{key: r[key] for key in ("test", "pass", "control")} for r in OUT if r["step"] == does]
        covered = "not tested" if not checks else "failing" if not all(c["pass"] for c in checks) else "in part" if waits else "in full"
        listed.append({"id": ident, "step": does, "tested": covered, "waits": waits, "checks": checks})
    strays = {r["step"] for r in OUT} - {does for _, does, _ in steps}
    good = sum(r["pass"] for r in OUT)
    result = {"pattern": lab.name, "when": time.strftime("%Y-%m-%d", time.gmtime()), **versions, "passed": good, "checks": len(OUT), "complete": good == len(OUT) and not strays, "steps": listed}
    for path in places(lab):
        path.write_text(json.dumps(result, indent=2) + "\n")
    say()
    by = {t: sum(s["tested"] == t for s in listed) for t in ("in full", "in part")}
    print(f"{good} of {len(OUT)} checks pass. Steps tested: {by['in full']} in full, {by['in part']} in part, of {len(steps)}. {round(time.time() - begun)} s")
    print("slowest:", ", ".join(f"{name} {s} s" for name, s in sorted(TOOK.items(), key=lambda x: -x[1])[:5]))
    return 0 if result["complete"] else 1


def finish_pair(folder, begun):
    """What two labs show together: labs/<lab>/with/<other>/results.json, beside the steps that each shows alone."""
    good, pair = sum(r["pass"] for r in OUT), f"{folder.parents[1].name} with {folder.name}"
    (folder / "results.json").write_text(json.dumps({"labs": pair, "when": time.strftime("%Y-%m-%d", time.gmtime()), "passed": good, "checks": [{k: r[k] for k in ("step", "test", "pass", "control")} for r in OUT]}, indent=2) + "\n")
    say()
    print(f"{good} of {len(OUT)} checks pass for {pair}. {round(time.time() - begun)} s")
    return 0 if good == len(OUT) else 1


def say():
    for r in OUT:
        control = "" if r["control"] is None else " (its control worked)" if r["control"] else " (ITS CONTROL FAILED)"
        print("pass" if r["pass"] else "FAIL", "|", r["step"], "|", r["test"] + control, "" if r["pass"] else "| " + r["got"])
