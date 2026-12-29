"""What custodians can and can't do with the main key: together they may replace it, and nobody may take it out."""

import json
import sys

from custodians import call, together

KEY = "keys/card-numbers"
with together(sys.argv[1:]) as (root, names):   # without a name, the two custodians of the ceremony
    def tried(method, path, body=None):
        try:
            return {"done": call(method, f"transit/{path}", body, root, "cards")}
        except SystemExit as stopped:
            return {"refused": str(stopped)[:160]}
        except Exception as error:
            return {"refused": f"{type(error).__name__}: {error}"[:160]}
    out = {"by": names, "export": tried("GET", "export/encryption-key/card-numbers"), "backup": tried("GET", "backup/card-numbers")}
    before = call("GET", f"transit/{KEY}", token=root, area="cards")["latest_version"]
    call("POST", f"transit/{KEY}/rotate", {}, root, "cards")
    out["replaced"] = [before, call("GET", f"transit/{KEY}", token=root, area="cards")["latest_version"]]
print(json.dumps(out))
