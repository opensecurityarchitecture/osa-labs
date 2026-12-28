"""Loads the lab's decoders and detections into Wazuh: python3 load.py <folder of detections>. Safe to run again.

Rules are standard Sigma. FIELDS says what Wazuh calls each field, so a rule from SigmaHQ loads as it is.
"""
import base64, glob, hashlib, json, os, ssl, sys, urllib.error, urllib.request

import yaml

HERE, HOME = os.path.dirname(os.path.abspath(__file__)), os.environ["LAB_HOME"]
ENV = dict(line.strip().split("=", 1) for line in open(f"{HOME}/soc/credentials/indexer.env"))
AUTH = "Basic " + base64.b64encode(f"admin:{ENV['WAZUH_INDEXER_ADMIN_PASSWORD']}".encode()).decode()
TLS = ssl.create_default_context(cafile=f"{HOME}/soc/certs/ca.crt")
CM, SA = "_plugins/_content_manager", "_plugins/_security_analytics"
CATEGORY = {"osa-falco": "security", "osa-kubernetes": "cloud-services"}
SOURCE = {"falco": "osa-falco", "kubernetes": "osa-kubernetes"}
FIELDS = {
    "osa-falco": {"rule": "rule.name", "priority": "log.level", "hostname": "host.hostname", "k8s.ns.name": "orchestrator.namespace",
                  "k8s.pod.name": "orchestrator.resource.name", "proc.name": "process.name", "proc.cmdline": "process.command_line"},
    "osa-kubernetes": {"verb": "event.action", "user.username": "user.name", "userAgent": "user_agent.original", "requestURI": "url.path",
                       "responseStatus.code": "http.response.status_code", "objectRef.resource": "orchestrator.resource.type",
                       "objectRef.subresource": "event.reason", "objectRef.namespace": "orchestrator.namespace", "objectRef.name": "orchestrator.resource.name",
                       "objectRef.apiGroup": "orchestrator.api_version", "apiGroup": "orchestrator.api_version"},
}


def call(method, path, body=None):
    data = None if body is None else json.dumps(body, default=str).encode()
    req = urllib.request.Request(f"https://localhost:9200/{path}", data, {"Authorization": AUTH, "Content-Type": "application/json"}, method=method)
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


def main(folder):
    for d in call("POST", f"{SA}/detectors/_search", {"size": 1000, "query": {"match_all": {}}})["hits"]["hits"]:
        if d["_source"]["name"].startswith("osa-"):
            call("DELETE", f"{SA}/detectors/{d['_id']}")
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
            product, rule = sigma(read(path))
        except KeyError as field:
            print(f"left out {os.path.basename(path)}: our records have no field {field}")
            continue
        rules.setdefault(product, []).append(send("rules", product, rule))
    promote("draft"); promote("test")
    for product, wanted in rules.items():
        call("POST", f"{SA}/detectors", {"type": "detector", "name": f"{product}-detector", "detector_type": product, "enabled": True, "schedule": {"period": {"interval": 1, "unit": "MINUTES"}},
             "inputs": [{"detector_input": {"description": "OSA labs", "indices": [f"wazuh-events-v5-{CATEGORY[product]}"], "custom_rules": [{"id": i} for i in wanted], "pre_packaged_rules": []}}], "triggers": []})
        print(f"{product}: {len(wanted)} rules are watching")


if __name__ == "__main__":
    main(sys.argv[1])
