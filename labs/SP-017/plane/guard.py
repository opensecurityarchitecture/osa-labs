"""The database's own firewall. It lets one caller in on one port, and tells the records about everybody else, the neighbours in its own zone included."""

import json
import subprocess
import time
from pathlib import Path

from common import keep_fresh, program_call, stamp

WHERE = json.loads(Path("/addresses.json").read_text())["machines"]
CALLER = WHERE["ledger.osa.test"]


def nft(*words, text=None):
    got = subprocess.run(["nft", *words], input=text, capture_output=True, text=True)
    if got.returncode:
        raise OSError(got.stderr.strip()[:200])
    return got.stdout


nft("-f", "-", text=f"""table inet host
delete table inet host
table inet host {{
 set tried {{ type ipv4_addr . inet_service; flags dynamic,timeout; timeout 2m; }}
 set tried6 {{ type ipv6_addr . inet_service; flags dynamic,timeout; timeout 2m; }}
 chain input {{
  type filter hook input priority 0; policy drop;
  iif lo accept
  ct state established,related accept
  icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert }} accept
  ip saddr {CALLER[0]} tcp dport 5432 accept
  ip6 saddr {CALLER[1]} tcp dport 5432 accept
  update @tried {{ ip saddr . tcp dport counter }}
  update @tried6 {{ ip6 saddr . tcp dport counter }}
 }}
}}
""")
keep_fresh()
print("ledger-db-guard is ready", flush=True)
known, stood = {a: name.removesuffix(".osa.test") for name, both in WHERE.items() for a in both}, {}
while True:
    time.sleep(1)
    try:
        found = []
        for name in ("tried", "tried6"):
            listed, before, stood[name] = json.loads(nft("-j", "list", "set", "inet", "host", name))["nftables"], stood.get(name, {}), {}   # what the firewall forgot, this forgets
            for item in next(x["set"] for x in listed if "set" in x).get("elem", []):
                source, port = item["elem"]["val"]["concat"]
                stood[name][source, port] = count = item["elem"]["counter"]["packets"]
                if count != before.get((source, port)):
                    found.append({"time": stamp(), "from": known.get(source, source), "to": "ledger-db", "address": source, "port": port, "answer": "refused by the database's own firewall"})
        if found:
            program_call("https://flow-records.osa.test:8443/records", "POST", found)
    except Exception as error:   # noqa: BLE001  the rules stand whatever happens here
        print("error:", type(error).__name__, str(error)[:160], flush=True)
