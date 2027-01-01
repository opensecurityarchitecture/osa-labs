"""The archive of every log."""

from s3 import Store


class Archive(Store):
    host, bucket = "archive.osa.test:8443", "logs"
