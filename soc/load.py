"""Loads the lab's decoders and detections into Wazuh: python3 load.py <folder of detections>. Safe to run again.

A rule with a recorded.jsonl beside it has to fire on each of those records, and stay silent on ordinary.jsonl. If one doesn't, nothing goes live.

Rules are standard Sigma. FIELDS says what Wazuh calls each field, so a rule from SigmaHQ loads as it is.
"""
import base64, glob, hashlib, json, os, ssl, sys, time, urllib.error, urllib.request

import yaml

HERE, HOME = os.path.dirname(os.path.abspath(__file__)), os.environ["LAB_HOME"]
INDEXER, WHO = os.environ.get("INDEXER", "https://localhost:9200"), os.environ.get("INDEXER_USER")
if not WHO:
    WHO = "admin:" + dict(line.strip().split("=", 1) for line in open(f"{HOME}/soc/credentials/indexer.env"))["WAZUH_INDEXER_ADMIN_PASSWORD"]
AUTH = "Basic " + base64.b64encode(WHO.encode()).decode()
TLS = ssl.create_default_context(cafile=os.environ.get("INDEXER_CA", f"{HOME}/soc/certs/ca.crt"))
CM, SA = "_plugins/_content_manager", "_plugins/_security_analytics"
CATEGORY = {"osa-falco": "security", "osa-kubernetes": "cloud-services", "osa-linux": "system-activity"}
SOURCE = {"falco": "osa-falco", "kubernetes": "osa-kubernetes", "linux": "osa-linux"}
FIELDS = {
    "osa-falco": {"rule": "rule.name", "priority": "log.level", "hostname": "host.hostname", "k8s.ns.name": "orchestrator.namespace",
                  "k8s.pod.name": "orchestrator.resource.name", "proc.name": "process.name", "proc.cmdline": "process.command_line"},
    "osa-kubernetes": {"verb": "event.action", "user.username": "user.name", "userAgent": "user_agent.original", "requestURI": "url.path",
                       "responseStatus.code": "http.response.status_code", "objectRef.resource": "orchestrator.resource.type",
                       "objectRef.subresource": "event.reason", "objectRef.namespace": "orchestrator.namespace", "objectRef.name": "orchestrator.resource.name",
                       "objectRef.apiGroup": "orchestrator.api_version", "apiGroup": "orchestrator.api_version"},
    "osa-linux": {"host": "host.hostname", "program": "process.name", "message": "message", "event": "event.action"},
}


def call(method, path, body=None):
    data = None if body is None else json.dumps(body, default=str).encode()
    req = urllib.request.Request(f"{INDEXER}/{path}", data, {"Authorization": AUTH, "Content-Type": "application/json"}, method=method)
    try:
        with urllib.request.urlopen(req, context=TLS, timeout=90) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        sys.exit(f"{method} {path}: {e.code} {e.read().decode()[:600]}")


def read(path):
    with open(path) as f:
        return yaml.safe_load(f)


def renamed(block, names):
    """The same selection with Wazuh's field names. A field that the records don't carry stops the rule."""
    if isinstance(block, list):
        return [renamed(b, names) for b in block]
    if not isinstance(block, dict):
        return block
    out = {}
    for key, value in block.items():
        field, *how = key.split("|")
        if field not in names:
            raise KeyError(field)
        out["|".join([names[field], *how])] = value
    return out


def sigma(rule):
    """Sigma keeps the title at the top level. Wazuh wants it under metadata, and gives each rule an id of its own."""
    product = SOURCE[rule["logsource"]["product"]]
    rule["logsource"] = {"product": product}
    rule["detection"] = {k: v if k == "condition" else renamed(v, FIELDS[product]) for k, v in rule["detection"].items()}
    about = {k: rule.pop(k) for k in ("title", "author", "description", "references", "date", "modified") if k in rule}
    rule["sigma_id"] = rule.pop("id")
    return product, {"metadata": about, "enabled": True, **{k: v for k, v in rule.items() if k != "related"}}


def community(folder):
    """The rules from SigmaHQ that community.txt names, each fetched once and checked against its checksum."""
    if not os.path.exists(f"{folder}/community.txt"):
        return
    lines = [line.split() for line in open(f"{folder}/community.txt") if line.strip() and not line.startswith("#")]
    commit = lines.pop(0)[1]
    os.makedirs(f"{HOME}/dl/sigma", exist_ok=True)
    for digest, path in lines:
        here = f"{HOME}/dl/sigma/{os.path.basename(path)}"
        if not os.path.exists(here) or hashlib.sha256(open(here, "rb").read()).hexdigest() != digest:
            urllib.request.urlretrieve(f"https://raw.githubusercontent.com/SigmaHQ/sigma/{commit}/{path}", here)
        if hashlib.sha256(open(here, "rb").read()).hexdigest() != digest:
            sys.exit(f"{path} is not the file that community.txt names")
        yield here


def promote(space):
    changes = call("GET", f"{CM}/promote?space={space}")["changes"]
    call("POST", f"{CM}/promote", {"space": space, "changes": changes})


def draft(folder):
    """The decoders and rules in the space where nothing is live yet, and then in the one for tests. Returns what `change` has to know: the integrations and each rule."""
    call("DELETE", f"{CM}/space/draft")
    ids = {}
    for name, category in CATEGORY.items():
        ids[name] = call("POST", f"{CM}/integrations", {"resource": {"metadata": {"title": name, "author": "OSA labs"}, "category": category, "enabled": True}})["message"]
    send = lambda what, owner, item: call("POST", f"{CM}/{what}", {"integration": ids[owner], "resource": item})["message"]
    root = send("decoders", "osa-falco", read(f"{HERE}/decoders/root.yml"))
    call("PUT", f"{CM}/policy/draft", {"resource": {"metadata": {"title": "OSA labs", "author": "OSA labs", "description": "The labs' own rules", "documentation": "", "references": []},
         "root_decoder": root, "filters": [], "enrichments": [], "enabled": True, "index_unclassified_events": False, "index_discarded_events": False}})
    for name in CATEGORY:
        send("decoders", name, read(f"{HERE}/decoders/{name}.yml"))
    rules = {}
    for path in [*sorted(glob.glob(f"{folder}/*/rule.yml")), *community(folder)]:
        try:
            text = open(path).read()
            product, rule = sigma(yaml.safe_load(text))
        except KeyError as field:
            print(f"left out {os.path.basename(path)}: our records have no field {field}")
            continue
        rules[os.path.basename(os.path.dirname(path)) if path.startswith(folder) else os.path.basename(path)] = {"id": send("rules", product, rule), "product": product, "text": text}
    promote("draft")
    return {"integrations": ids, "rules": rules}


def by_product(rules):
    return {p: [r["id"] for r in rules.values() if r["product"] == p] for p in {r["product"]: 0 for r in rules.values()}}


def tried(folder, ids):
    """Wazuh's own engine reads each recorded event. Returns what went wrong, by rule.

    Right after a load the engine's first answer is empty now and then (one load in twelve, on 5.0.0). So a rule counts as silent only after five seconds of asking.
    """
    wrong = {}

    def fired(rule, event):
        got = call("POST", f"{CM}/logtest", {"integration": ids[SOURCE[rule["logsource"]["product"]]], "space": "test", "queue": 1, "location": "/recorded", "event": event, "trace_level": "NONE"})["message"]
        return rule["title"] in [m["rule"]["title"] for m in got["detection"].get("matches", [])]
    for path in sorted(glob.glob(f"{folder}/*/rule.yml")):
        rule = read(path)
        for name, fires in (("recorded", True), ("ordinary", False)):
            file = f"{os.path.dirname(path)}/{name}.jsonl"
            for event in open(file).read().splitlines() if os.path.exists(file) else []:
                until = time.time() + 5
                while (hit := fired(rule, event)) != fires and fires and time.time() < until:
                    time.sleep(0.25)
                if hit != fires:
                    wrong[os.path.basename(os.path.dirname(path))] = ("stays silent on" if fires else "fires on an ordinary event:") + " " + event[:120]
    return wrong


def detector(product, wanted):
    return {"type": "detector", "name": f"{product}-detector", "detector_type": product, "enabled": True, "schedule": {"period": {"interval": 1, "unit": "MINUTES"}},
            "inputs": [{"detector_input": {"description": "OSA labs", "indices": [f"wazuh-events-v5-{CATEGORY[product]}"], "custom_rules": [{"id": i} for i in wanted], "pre_packaged_rules": []}}], "triggers": []}


def detectors():
    return {d["_source"]["name"]: d["_id"] for d in call("POST", f"{SA}/detectors/_search", {"size": 1000, "query": {"match_all": {}}})["hits"]["hits"] if d["_source"]["name"].startswith("osa-")}


def live(rules):
    """Everything new at once. The engine lets no rule go while a detector uses it, so the detectors go first, and for a minute nothing is watched. `change` avoids that."""
    for old in detectors().values():
        call("DELETE", f"{SA}/detectors/{old}")
    promote("test")
    for product, wanted in by_product(rules).items():
        call("POST", f"{SA}/detectors", detector(product, wanted))
        print(f"{product}: {len(wanted)} rules are watching")


def change(folder, known, publish):
    """Only the rules that differ, so that all the others go on watching. `known` holds the integrations and, for each live rule, its id, its product and its text.

    Returns what went wrong, by rule, and what is known afterwards. Without `publish` everything is put back.
    """
    ids, old = known["integrations"], known["rules"]
    texts = {os.path.basename(os.path.dirname(p)): open(p).read() for p in sorted(glob.glob(f"{folder}/*/rule.yml"))}
    new, gone = {}, [name for name in old if name not in texts]
    for name, text in texts.items():
        if name in old and old[name]["text"] == text:
            new[name] = old[name]
            continue
        product, rule = sigma(yaml.safe_load(text))
        if name in old:
            call("PUT", f"{CM}/rules/{old[name]['id']}", {"resource": rule})
        new[name] = {"id": old[name]["id"] if name in old else call("POST", f"{CM}/rules", {"integration": ids[product], "resource": rule})["message"], "product": product, "text": text}
    promote("draft")
    wrong = tried(folder, ids)
    if wrong or not publish:
        for name in new:
            if name not in old:
                call("DELETE", f"{CM}/rules/{new[name]['id']}")
            elif new[name]["text"] != old[name]["text"]:
                call("PUT", f"{CM}/rules/{old[name]['id']}", {"resource": sigma(yaml.safe_load(old[name]["text"]))[1]})
        promote("draft")
        return wrong, known
    watching = detectors()
    if gone:   # a rule leaves its detector before it goes
        for product, wanted in by_product({n: r for n, r in new.items() if n in old}).items():
            call("PUT", f"{SA}/detectors/{watching[f'{product}-detector']}", detector(product, wanted))
        for name in gone:
            call("DELETE", f"{CM}/rules/{old[name]['id']}")
        promote("draft")
    promote("test")
    for product, wanted in by_product(new).items():
        name = f"{product}-detector"
        call(*(("PUT", f"{SA}/detectors/{watching[name]}") if name in watching else ("POST", f"{SA}/detectors")), detector(product, wanted))
    return {}, {"integrations": ids, "rules": new}


def main(folder):
    known = draft(folder)
    if wrong := tried(folder, known["integrations"]):
        sys.exit("nothing goes live: " + "; ".join(f"{name} {why}" for name, why in wrong.items()))
    live(known["rules"])


if __name__ == "__main__":
    main(sys.argv[1])
