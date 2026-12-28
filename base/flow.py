"""
Draws the attack side of a scenario as an Attack Flow: the open format of MITRE's Center for Threat-Informed Defense, for reading an attack as a story.
Open the file in the Attack Flow Builder: https://center-for-threat-informed-defense.github.io/attack-flow/ui/

./lab readme writes attack-flow.json from attack.json, so nobody edits it.
"""

import json
import uuid

OURS = uuid.UUID("5a0f1c1e-7f64-4c4d-9d0e-0b6a2f7f1d59")
KIND = "extension-definition--fb9c968a-745b-4ade-9b25-c324172197f4"
MAKER = "identity--d673f8cb-c168-42da-8ed4-0cb26725f86c"   # the project that keeps the format


def flow(book):
    """An action for each step, a condition for what it led to, and a condition for each end."""
    def ref(kind, at, also=""):
        return f"{kind}--{uuid.uuid5(OURS, at + also)}"

    def thing(kind, ident, **more):
        return {"type": kind, "spec_version": "2.1", "id": ident, "created_by_ref": book["created_by"], "created": book["created"], "modified": book["modified"], **more, "extensions": {KIND: {"extension_type": "new-sdo"}}}

    def to(at):
        return [ref("attack-action" if steps[at]["type"] == "action" else "attack-condition", at)]

    steps, objects = book["workflow"], []
    for at, step in steps.items():
        if step["type"] == "end":
            objects.append(thing("attack-condition", to(at)[0], description=f"{step['name']}. {step['description']}"))
        elif step["type"] == "action":
            technique = next((r["external_id"] for r in step["external_references"] if r["name"] == "MITRE ATT&CK"), None)
            led = to(step["on_completion"]) if "on_completion" in step else [ref("attack-condition", at, "worked")]
            objects.append(thing("attack-action", to(at)[0], name=step["name"], **({"technique_id": technique} if technique else {}), description=step["description"], effect_refs=led))
            if "on_success" in step:
                objects.append(thing("attack-condition", led[0], description="It works", on_true_refs=to(step["on_success"]), on_false_refs=to(step["on_failure"])))
    whole = thing("attack-flow", ref("attack-flow", book["id"]), name=book["name"], description=book["description"], start_refs=to(steps[book["workflow_start"]]["on_completion"]), scope="emulation-plan")
    maker = {"type": "identity", "spec_version": "2.1", "id": book["created_by"], "created": book["created"], "modified": book["modified"], "name": "Open Security Architecture", "identity_class": "organization"}
    centre = {"type": "identity", "spec_version": "2.1", "id": MAKER, "created_by_ref": MAKER, "created": "2022-08-02T19:34:35.143Z", "modified": "2022-08-02T19:34:35.143Z", "name": "MITRE Center for Threat-Informed Defense", "identity_class": "organization"}
    form = {"type": "extension-definition", "spec_version": "2.1", "id": KIND, "created_by_ref": MAKER, "created": "2022-08-02T19:34:35.143Z", "modified": "2022-08-02T19:34:35.143Z", "name": "Attack Flow",
            "description": "Extends STIX 2.1 with features to create Attack Flows.", "schema": "https://center-for-threat-informed-defense.github.io/attack-flow/stix/attack-flow-schema-2.0.0.json", "version": "2.0.0",
            "extension_types": ["new-sdo"]}
    return json.dumps({"type": "bundle", "id": ref("bundle", book["id"]), "objects": [form, centre, maker, whole, *objects]}, indent=2, ensure_ascii=False) + "\n"
