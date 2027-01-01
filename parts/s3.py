"""The few calls to a store that the labs need, signed the way S3 asks (AWS Signature Version 4). Each lab says which store in a class of its own, with the store's `host` and `bucket`."""

import base64
import datetime
import hashlib
import hmac
import html
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request


class Stay(urllib.request.HTTPRedirectHandler):
    """The signature is for this address alone, so an answer that sends the caller on to another one comes back as it is."""

    def redirect_request(self, *_):
        return None


def part(text, name):
    """One field of the store's answer. A name with an ampersand stands there as XML writes it."""
    return html.unescape(next(iter(re.findall(f"<{name}>([^<]*)", text)), ""))


class Store:
    host, bucket, trust = "", "", "/lab/trust.pem"

    def __init__(self, who, key):
        self.who, self.key = who, key
        self.opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=self.trust)), Stay)

    def call(self, method, path, query=None, body=b"", headers=None):
        """Returns the code, the body and the headers. A refusal is an answer like any other."""
        now = datetime.datetime.now(datetime.timezone.utc)
        when, day, digest = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d"), hashlib.sha256(body).hexdigest()
        send = {"host": self.host, "x-amz-content-sha256": digest, "x-amz-date": when, **{k.lower(): v for k, v in (headers or {}).items()}}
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
        request = urllib.request.Request(f"https://{self.host}{path}" + (f"?{query}" if query else ""), method=method, data=body or None, headers=send)
        try:
            with self.opener.open(request, timeout=20) as got:
                return got.status, got.read(), dict(got.headers)
        except urllib.error.HTTPError as error:
            return error.code, error.read(), dict(error.headers)

    def page(self, bucket, **query):
        """One page of a bucket's list, with up to a thousand names."""
        code, text, _ = self.call("GET", f"/{bucket or self.bucket}", {"max-keys": "1000", **query})
        if code != 200:   # an empty list would say that there is nothing, to a program that may not look
            raise OSError(f"the store answers {code} to {self.who}, who asks for the list of {bucket or self.bucket}")
        return text.decode()

    def names(self, bucket="", prefix=""):
        found, more = [], {}
        while True:
            page = self.page(bucket, **{"list-type": "2"}, prefix=prefix, **more)
            found += map(html.unescape, re.findall(r"<Key>([^<]+)</Key>", page))
            if part(page, "IsTruncated") != "true":
                return found
            more = {"start-after": found[-1]}

    def first(self, prefix="", bucket=""):
        """Each name with its first version. Whoever hides a record under a mark, or writes over it, adds a version, and the first one stays."""
        found, more = {}, {}
        while True:
            page = self.page(bucket, versions="", prefix=prefix, **more)
            for one in re.findall(r"<Version>(.*?)</Version>", page, re.S):   # the newest comes first
                found[part(one, "Key")] = part(one, "VersionId")
            if part(page, "IsTruncated") != "true":
                return dict(sorted(found.items()))
            more = {"key-marker": part(page, "NextKeyMarker"), "version-id-marker": part(page, "NextVersionIdMarker")}

    def read(self, name, version, bucket=""):
        code, text, _ = self.call("GET", f"/{bucket or self.bucket}/{name}", {"versionId": version})
        return code, text
