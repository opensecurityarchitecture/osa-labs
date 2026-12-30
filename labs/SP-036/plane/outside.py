"""Two places outside: an authority that takes reports, and the company's status page, which stands at another provider. Neither depends on anything of ours."""

import json
import os
import secrets
import threading
from pathlib import Path

from common import No, keep, note, serve, signed, stamp, still_connected

NAME, STATE = os.environ["NAME"], Path("/state/page.json")
page = json.loads(STATE.read_text()) if STATE.exists() else {"says": "All services work.", "since": stamp()}


def answer(call):
    what = (call.method, call.path)
    if NAME == "regulator" and what == ("POST", "/reports"):
        missing = [k for k in ("company", "duty", "what happened", "aware since", "systems", "contact") if not call.body.get(k)]
        if missing:
            raise No(400, f"the report has no {', '.join(missing)}")
        receipt = f"R-{secrets.token_hex(4)}"
        note("/evidence/regulator.jsonl", receipt=receipt, **call.body)
        return {"receipt": receipt, "at": stamp()}
    if NAME == "status" and what == ("GET", "/"):
        return page
    if NAME == "status" and what == ("POST", "/"):
        if not signed(call.raw, call.signature, "/lab/statements.pub"):
            raise No(403, "a statement carries the signature of the company")
        page.update(says=call.body["says"], since=stamp())
        keep(STATE, page)
        return page
    raise No(404, "there is nothing here")


threading.Thread(target=still_connected, daemon=True).start()
print(f"{NAME} is ready", flush=True)
serve(answer, known=False)
