"""The archive of the card log."""

from s3 import Store


class Archive(Store):
    host, bucket = "card-archive.osa.test:8443", "card-log"
