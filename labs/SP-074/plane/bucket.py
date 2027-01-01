"""The locked store for the copies of the bookings."""

from s3 import Store


class Archive(Store):
    host, bucket = "copy-vault.osa.test:8443", "bookings"
