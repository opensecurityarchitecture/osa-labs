"""The store of the evidence."""

from s3 import Store


class Archive(Store):
    host, bucket = "evidence.osa.test:8443", "evidence"
