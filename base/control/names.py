"""Takes the way out from the settings of the cluster's name server: a ConfigMap on standard input, and the changed one on standard output."""

import json
import re
import sys

settings = json.load(sys.stdin)
text, n = re.subn(r"\n\s*forward \. /etc/resolv\.conf( \{[^}]*\})?", "", settings["data"]["Corefile"])
if n != 1:
    sys.exit("the name server's settings look different from what this program knows")
settings["data"]["Corefile"] = text.rstrip() + "\nosa-registry:53 osa-registry.localhost:53 osa-events:53 {\n    forward . /etc/resolv.conf\n    cache 30\n}\n"
print(json.dumps({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "coredns", "namespace": "kube-system"}, "data": settings["data"]}))
