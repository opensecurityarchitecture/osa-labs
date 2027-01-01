"""The store of the records of use."""

from s3 import Store


class Archive(Store):
    host, bucket = "activity-records.osa.test:8443", "activity"

    def names(self, prefix=""):
        """Records that somebody has hidden under a mark are on this list too."""
        return list(self.first(prefix))
