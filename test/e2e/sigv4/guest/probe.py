"""boto3 probe of the SigV4 e2e test (test/e2e/sigv4_test.go), run in the
Guest. It uses boto3 as any program would, with the Placeholder keys from
the environment, and prints one JSON line per call: the operation, whether
it succeeded, the HTTP status, the error code, and what the SDK sent
(x-amz-content-sha256 and Expect), never a credential.

    python3 sv-probe.py <bucket> <prefix>
"""
import hashlib
import json
import os
import sys

import boto3
from botocore.config import Config

bucket, prefix = sys.argv[1], sys.argv[2]
sent = {}


def text(v):
    return v.decode() if isinstance(v, bytes) else (v or "")


def record(request, **_):
    sent["sha256"] = text(request.headers.get("x-amz-content-sha256", ""))
    sent["expect"] = text(request.headers.get("Expect", ""))


def out(op, fn):
    sent.clear()
    r = {"op": op, "ok": True}
    try:
        res = fn()
        if isinstance(res, dict):
            r.update(res)
    except Exception as e:  # noqa: BLE001
        r["ok"] = False
        resp = getattr(e, "response", {}) or {}
        r["status"] = resp.get("ResponseMetadata", {}).get("HTTPStatusCode", 0)
        r["code"] = resp.get("Error", {}).get("Code", type(e).__name__)
    r["sent_sha256"] = sent.get("sha256", "")
    r["sent_expect"] = sent.get("expect", "")
    print(json.dumps(r), flush=True)


cfg = Config(retries={"max_attempts": 1, "mode": "standard"}, s3={"addressing_style": "virtual"})
s3 = boto3.client("s3", config=cfg)
sts = boto3.client("sts", config=cfg)
ddb = boto3.client("dynamodb", config=cfg)
for c in (s3, sts, ddb):
    c.meta.events.register("before-send.*.*", record)

body = os.urandom(2 * 1024 * 1024)
key = prefix + "/boto3.bin"
out("sts.GetCallerIdentity", lambda: {"arn": sts.get_caller_identity()["Arn"]})
out("s3.PutObject", lambda: (s3.put_object(Bucket=bucket, Key=key, Body=body), {})[1])
out("s3.GetObject", lambda: {"same": hashlib.sha256(s3.get_object(Bucket=bucket, Key=key)["Body"].read()).hexdigest()
                                    == hashlib.sha256(body).hexdigest()})
out("s3.ListObjectsV2", lambda: {"keys": [o["Key"] for o in s3.list_objects_v2(Bucket=bucket, Prefix=prefix).get("Contents", [])]})
out("s3.DeleteObject", lambda: (s3.delete_object(Bucket=bucket, Key=key), {})[1])
out("dynamodb.ListTables", lambda: {"tables": ddb.list_tables()["TableNames"]})
