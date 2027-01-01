"""The locked store of the vault."""

from s3 import Store


class Archive(Store):
    host, bucket = "vault-store.osa.test:8443", "copies"
    trust = "/lab/recovery-ca.pem"
