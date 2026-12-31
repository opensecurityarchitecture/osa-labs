"""The few calls to the log store that the lab needs, signed the way S3 asks (AWS Signature Version 4)."""

import base64
import datetime
import hashlib
import hmac
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request

HOST = "activity-records.osa.test:8443"


class Store:
    def __init__(self, who, key, ca="/lab/trust.pem"):
        self.who, self.key, self.context = who, key, ssl.create_default_context(cafile=ca)

    def call(self, method, path, query=None, body=b"", headers=None):
        """Returns the code, the body and the headers. A refusal is an answer like any other."""
        now = datetime.datetime.now(datetime.timezone.utc)
        when, day, digest = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d"), hashlib.sha256(body).hexdigest()
        send = {"host": HOST, "x-amz-content-sha256": digest, "x-amz-date": when, **{k.lower(): v for k, v in (headers or {}).items()}}
        if body:   # S3 wants a second checksum on a lock or a policy
            send["content-md5"] = base64.b64encode(hashlib.md5(body).digest()).decode()
        query = "&".join(f"{urllib.parse.quote(k, safe='')}={urllib.parse.quote(v, safe='')}" for k, v in sorted((query or {}).items()))
        path, names, scope = urllib.parse.quote(path), ";".join(sorted(send)), f"{day}/lab/s3/aws4_request"
        asked = "\n".join([method, path, query, *(f"{k}:{send[k]}" for k in sorted(send)), "", names, digest])
        text = "\n".join(["AWS4-HMAC-SHA256", when, scope, hashlib.sha256(asked.encode()).hexdigest()])
        key = f"AWS4{self.key}".encode()
        for part in (day, "lab", "s3", "aws4_request"):
            key = hmac.new(key, part.encode(), hashlib.sha256).digest()
        send["authorization"] = f"AWS4-HMAC-SHA256 Credential={self.who}/{scope}, SignedHeaders={names}, Signature={hmac.new(key, text.encode(), hashlib.sha256).hexdigest()}"
        request = urllib.request.Request(f"https://{HOST}{path}" + (f"?{query}" if query else ""), method=method, data=body or None, headers=send)
        try:
            with urllib.request.urlopen(request, context=self.context, timeout=20) as got:
                return got.status, got.read(), dict(got.headers)
        except urllib.error.HTTPError as error:
            return error.code, error.read(), dict(error.headers)

    def first(self, prefix="", bucket="activity"):
        """Each record's name, with its first version. Whoever hides a record under a mark, or writes over it, adds a version, and the first one stays."""
        part = lambda one, name: next(iter(re.findall(f"<{name}>([^<]*)", one)), "")
        found, after = {}, {}
        while True:   # a thousand versions at a time
            code, text, _ = self.call("GET", f"/{bucket}", {"versions": "", "prefix": prefix, "max-keys": "1000", **after})
            if code != 200:   # an empty list would say that there is nothing, to a program that may not look
                raise OSError(f"the store answers {code} to {self.who}, who asks for the list of {bucket}")
            page = text.decode()
            for one in re.findall(r"<Version>(.*?)</Version>", page, re.S):   # the newest comes first
                found[part(one, "Key")] = part(one, "VersionId")
            if part(page, "IsTruncated") != "true":
                return dict(sorted(found.items()))
            after = {"key-marker": part(page, "NextKeyMarker"), "version-id-marker": part(page, "NextVersionIdMarker")}

    def names(self, prefix=""):
        return list(self.first(prefix))

    def read(self, name, version, bucket="activity"):
        code, text, _ = self.call("GET", f"/{bucket}/{name}", {"versionId": version})
        return code, text
