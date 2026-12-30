"""The web filter in front of the greeting. Security operations write a word, and seconds later no call with that word comes through. It passes everything else on to one of the two copies."""

import itertools
import threading
import time
import urllib.parse

from common import No, keep_fresh, note, program_call, serve

LOG, COPIES = "/evidence/filter.jsonl", itertools.cycle(("web-1", "web-2"))
rules = []


def follow():
    global rules
    while True:
        try:
            new = [r["word"].lower() for r in program_call("https://findings.osa.test:8443/blocks")]
            if new != rules:
                note(LOG, rules=new)
            rules = new
        except (No, OSError, ValueError) as error:   # without its source it goes on with the rules it has
            print("later:", str(error)[:200], flush=True)
        time.sleep(2)


def answer(call):
    if (call.method, call.path) != ("GET", "/hello"):
        raise No(404, "there is nothing here")
    name = call.query.get("name", "stranger")
    if stopped := next((r for r in rules if r in name.lower()), None):
        note(LOG, caller=call.address, blocked=stopped)
        raise No(403, "the web filter stopped this call")
    for copy in (next(COPIES), next(COPIES)):
        try:
            said = program_call(f"https://{copy}.osa.test:8443/hello?name={urllib.parse.quote(name)}")
            note(LOG, caller=call.address, passed=copy, name=name[:60])
            return said
        except No:
            raise
        except OSError:   # this copy starts again just now, so the other one answers
            continue
    raise No(503, "neither copy answers")


if __name__ == "__main__":
    keep_fresh()
    threading.Thread(target=follow, daemon=True).start()
    print("greeting is ready", flush=True)
    serve(answer, pair=("/keys/greeting.pem", "/keys/greeting-key.pem"), known=False)
