#!/usr/bin/env python3
"""
Every playbook in this repository against the schemas of CACAO 2.0, the open standard for them.

    base/standard.py SCHEMAS     SCHEMAS is a checkout of github.com/oasis-open/cacao-json-schemas. Needs the package jsonschema

`./lab play --check` reads the playbooks for what our own runner needs, and this for what everybody else's does.
"""

import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

ROOT = Path(__file__).resolve().parent.parent
SCHEMAS = Path(sys.argv[1]) / "schemas"


def resource(file):
    return Resource.from_contents(json.loads(file.read_text()), default_specification=DRAFT202012)


found = {file: resource(file) for file in SCHEMAS.rglob("*.json")}
known = Registry(retrieve=lambda uri: resource(SCHEMAS / uri.split("/schemas/")[-1])).with_resources([(r.contents["$id"], r) for r in found.values() if "$id" in r.contents])
top = Draft202012Validator(json.loads((SCHEMAS / "playbook.json").read_text()), registry=known)
bad, files = 0, [f for f in sorted(ROOT.glob("labs/*/scenarios/*/*.json")) if f.stem in ("attack", "event", "defence")]
for file in files:
    for fault in sorted(top.iter_errors(json.loads(file.read_text())), key=lambda e: str(e.path)):
        bad += 1
        print(f"{file.relative_to(ROOT)}: {'/'.join(map(str, fault.path))}: {fault.message[:200]}")
print(f"{len(files)} playbooks, {bad} faults")
sys.exit(bool(bad) or not files)
