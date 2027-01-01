"""What the programs of the monitoring platform share, beside the common part."""

from common import program_call, stamp

MORE = "/lab/more-programs"


def more():
    """Programs that another lab adds to the monitoring platform, each with an identity of its own. They may read alerts and write records. The signed list says what else."""
    try:
        with open(MORE) as file:
            return set(file.read().split())
    except FileNotFoundError:
        return set()


def tell(event, message, host="monitoring", program="monitoring"):
    """A record of the platform's own, into the same stream as everybody else's."""
    program_call("https://arrivals.osa.test:8443/records", "POST", [{"time": stamp(), "host": host, "program": program, "event": event, "message": message}])
