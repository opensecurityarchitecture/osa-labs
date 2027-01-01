"""The store of every call that an agent makes."""

from s3 import Store


class Archive(Store):
    host, bucket = "agent-log.osa.test:8443", "calls"
