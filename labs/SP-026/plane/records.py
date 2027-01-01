"""Records for the card log, which wait here while the log is away, and an area of the key service."""

import time

from common import No, program_call, stamp


def tell(what, **about):
    """One record for the card log. No caller passes a card number here, and the log refuses a record that holds one."""
    waiting.append({"time": stamp(), "what": what, **about})


waiting = []


def send_records():
    while True:
        while waiting:
            try:
                program_call("https://card-log.osa.test:8443/records", "POST", waiting[0])
                waiting.pop(0)
            except No as no:   # the log won't have this one, and the next one still goes
                print("a record was refused:", no.why, flush=True)
                waiting.pop(0)
            except OSError:   # they wait here until the log answers
                break
        time.sleep(0.5)


class Keys:
    """An area of the key service, signed in with this program's own identity."""

    def __init__(self, area):
        self.at, self.token, self.until = f"https://keys.osa.test:8200/v1/{area}/", None, 0

    def __call__(self, path, body=None):
        if time.time() > self.until:
            got = program_call(f"{self.at}auth/cert/login", "POST", {})["auth"]
            self.token, self.until = got["client_token"], time.time() + got["lease_duration"] / 2
        return program_call(self.at + path, "GET" if body is None else "POST", body, {"X-Vault-Token": self.token})
