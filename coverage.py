#!/usr/bin/env python3
"""How much of each pattern a lab can simulate, from parts.json and the patterns in osa-data.

    python3 coverage.py <path to osa-data> [SP-074 ...]
"""
import collections
import glob
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SKIP = {"SP-000", "SP-999"}


def main():
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    types = json.load(open(f"{HERE}/parts.json"))["types"]
    shared = json.load(open(f"{sys.argv[1]}/data/part-types.json"))["types"]
    if set(types) != set(shared):
        raise SystemExit(f"parts.json and part-types.json differ: {sorted(set(types) ^ set(shared))}")
    rows, total, steps, roles = [], collections.Counter(), collections.Counter(), set()
    for path in sorted(glob.glob(f"{sys.argv[1]}/data/patterns/SP-*.json")):
        pattern = json.load(open(path))
        if pattern["id"] in SKIP or not pattern.get("architecture") or pattern["metadata"]["status"] == "deprecated":
            continue
        parts = pattern["architecture"]["components"]
        people = {c["id"] for c in parts if c["kind"] == "actor"}
        roles |= {c["role"] for c in parts if c["kind"] == "actor"}
        marks = collections.Counter(types[c["type"]]["mark"] if c.get("type") in types else "own" for c in parts if c["kind"] != "actor")
        steps["all"] += len(pattern["architecture"]["flows"])
        steps["people"] += sum(f["from"] in people or f["to"] in people for f in pattern["architecture"]["flows"])
        total += marks
        rows.append((pattern["id"], pattern["title"], marks, [(c["name"], c.get("type")) for c in parts if c["kind"] != "actor"], len(people)))
    count = sum(total.values())
    if len(sys.argv) == 2:
        for ident, title, marks, _, people in sorted(rows, key=lambda r: -(r[2]["real"] + r[2]["stand-in"]) / sum(r[2].values())):
            print(f"{ident} {100 * (marks['real'] + marks['stand-in']) / sum(marks.values()):3.0f}%  real {marks['real']:2} stand-in {marks['stand-in']:2} exercise {marks['exercise']} own {marks['own']:2} people {people:2}  {title}")
    print(f"{len(rows)} patterns, {count} parts: " + ", ".join(f"{total[m]} {m} ({100 * total[m] / count:.0f}%)" for m in ("real", "stand-in", "exercise", "own")) + f". Steps with a person: {steps['people']} of {steps['all']}, in {len(roles)} roles.")
    for ident, title, marks, parts, people in rows:
        if ident in sys.argv[2:]:
            print(f"\n{ident} {title}, {people} people")
            for name, kind in parts:
                entry = types.get(kind)
                print(f"  {name}: " + (f"{entry['mark']}, {', '.join(entry['with']) or 'nothing yet'}" if entry else "this pattern's own part, to be decided with its lab"))


main()
