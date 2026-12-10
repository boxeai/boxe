"""Record requests made by botocore for the sigv4 round-trip tests.

Each operation runs twice, once with Placeholder credentials and once with the
"real" ones (also fake). A before-send handler captures the request and
answers 200 without touching the network. Writes the fixture JSON to stdout
(../../sdk/python.json). Run it with ../run.sh.
"""

import base64
import io
import json
import sys
import uuid

import botocore
import botocore.session
from botocore.awsrequest import AWSResponse
from botocore.config import Config

# Never test/test: the AWS simulator the e2e suites use treats that pair as admin.
PLACEHOLDER = {"access_key_id": "AKIDBOXEPLACEHOLDER", "secret_access_key": "boxe-placeholder-secret-not-a-real-key"}
PLACEHOLDER_TOKEN = "boxe-placeholder-session-token"
REAL = {"access_key_id": "AKIAIOSFODNN7EXAMPLE", "secret_access_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}
REAL_TOKEN = "FwoGZXIvYXdzEXAMPLE//////////wEaDEXAMPLESESSIONTOKEN+/=="

VARIANTS = [
    ("role", None, REAL_TOKEN),
    ("static", None, None),
    ("guest-token-role", PLACEHOLDER_TOKEN, REAL_TOKEN),
    ("guest-token-static", PLACEHOLDER_TOKEN, None),
]

# amz-sdk-invocation-id is random and signed; pin it so both runs match.
uuid.uuid4 = lambda: uuid.UUID("00000000-0000-4000-8000-000000000000")


class _Raw:
    def stream(self, **kwargs):
        yield b""

    def read(self, *a, **k):
        return b""


class Unseekable(io.RawIOBase):
    """A readable stream without seek or tell, like a pipe."""

    def __init__(self, data):
        self._b = io.BytesIO(data)

    def readable(self):
        return True

    def readinto(self, b):
        return self._b.readinto(b)

    def seekable(self):
        return False


OPS = [
    # name, service, region, config kwargs, operation, params
    ("s3-put-object", "s3", "us-west-2", {}, "put_object",
     lambda: dict(Bucket="boxe-fixtures", Key="dir/hello world+ü~!.txt", Body=b"hello, world\n",
                  ContentType="text/plain", Metadata={"note": "  spaced   value  "})),
    ("s3-put-object-unseekable", "s3", "us-west-2", {}, "put_object",
     lambda: dict(Bucket="boxe-fixtures", Key="stream.bin", Body=Unseekable(b"x" * 9000))),
    ("s3-get-object", "s3", "us-west-2", {}, "get_object",
     lambda: dict(Bucket="boxe-fixtures", Key="a/b c/d%e.txt", Range="bytes=0-9",
                  ResponseContentType="text/plain; charset=utf-8",
                  ResponseContentDisposition='attachment; filename="x y.txt"')),
    ("s3-list-objects-v2", "s3", "us-west-2", {}, "list_objects_v2",
     lambda: dict(Bucket="boxe-fixtures", Prefix="a b/ü", Delimiter="/", MaxKeys=7, StartAfter="a b/=&?",
                  EncodingType="url")),
    ("s3-list-objects-path-style", "s3", "us-west-2", {"s3": {"addressing_style": "path"}}, "list_objects_v2",
     lambda: dict(Bucket="boxe-fixtures", Prefix="p/", FetchOwner=True)),
    ("s3-list-objects-us-east-1", "s3", "us-east-1", {}, "list_objects_v2",
     lambda: dict(Bucket="boxe-fixtures", Prefix="p/")),
    ("s3-get-object-dualstack", "s3", "us-west-2", {"use_dualstack_endpoint": True}, "get_object",
     lambda: dict(Bucket="boxe-fixtures", Key="k")),
    ("s3-head-object-fips", "s3", "us-east-1", {"use_fips_endpoint": True}, "head_object",
     lambda: dict(Bucket="boxe-fixtures", Key="k")),
    ("s3-delete-objects", "s3", "us-west-2", {}, "delete_objects",
     lambda: dict(Bucket="boxe-fixtures", Delete={"Objects": [{"Key": "one"}, {"Key": "two"}]})),
    ("s3-create-multipart-upload", "s3", "us-west-2", {}, "create_multipart_upload",
     lambda: dict(Bucket="boxe-fixtures", Key="big.bin")),
    ("s3-upload-part", "s3", "us-west-2", {}, "upload_part",
     lambda: dict(Bucket="boxe-fixtures", Key="big.bin", UploadId="up/load+id", PartNumber=2, Body=b"y" * 4096)),
    ("sts-get-caller-identity", "sts", "us-west-2", {}, "get_caller_identity", lambda: {}),
    ("sts-get-caller-identity-fips", "sts", "us-east-1", {"use_fips_endpoint": True}, "get_caller_identity", lambda: {}),
    ("sts-get-caller-identity-dualstack", "sts", "us-west-2", {"use_dualstack_endpoint": True}, "get_caller_identity", lambda: {}),
    ("dynamodb-get-item", "dynamodb", "us-west-2", {}, "get_item",
     lambda: dict(TableName="boxe", Key={"pk": {"S": "a b"}})),
    ("ec2-describe-instances", "ec2", "us-west-2", {}, "describe_instances",
     lambda: dict(Filters=[{"Name": "tag:Name", "Values": ["b", "a", "a b"]},
                           {"Name": "instance-state-name", "Values": ["running"]}],
                  InstanceIds=["i-2", "i-1"])),
    ("lambda-list-functions", "lambda", "us-west-2", {}, "list_functions",
     lambda: dict(MaxItems=5, Marker="m/+ =")),
    ("iam-list-users", "iam", "us-east-1", {}, "list_users", lambda: dict(PathPrefix="/team/")),
    ("route53-list-hosted-zones", "route53", "us-east-1", {}, "list_hosted_zones", lambda: dict(MaxItems="3")),
]


def record(session, op, creds):
    name, service, region, cfg, method, params = op
    captured = []

    def before_send(request, **kwargs):
        body = request.body
        if body is None:
            data = b""
        elif isinstance(body, (bytes, bytearray)):
            data = bytes(body)
        elif isinstance(body, str):
            data = body.encode()
        else:
            data = body.read()
            if isinstance(data, str):
                data = data.encode()
        captured.append({
            "method": request.method,
            "url": request.url,
            "headers": [[k, v.decode() if isinstance(v, bytes) else v] for k, v in request.headers.items()],
            "body_base64": base64.b64encode(data).decode(),
        })
        return AWSResponse(request.url, 200, {}, _Raw())

    client = session.create_client(
        service, region_name=region,
        aws_access_key_id=creds["access_key_id"], aws_secret_access_key=creds["secret_access_key"],
        aws_session_token=creds.get("session_token"),
        config=Config(retries={"max_attempts": 1, "mode": "standard"}, **cfg))
    client.meta.events.register_first("before-send", before_send)
    try:
        getattr(client, method)(**params())
    except Exception:
        pass  # the empty 200 often fails to parse; only the request matters
    if len(captured) != 1:
        raise SystemExit(f"{name}: captured {len(captured)} requests")
    return captured[0]


def main():
    session = botocore.session.get_session()
    cases = []
    for op in OPS:
        for vname, gtok, rtok in VARIANTS:
            g, r = dict(PLACEHOLDER), dict(REAL)
            if gtok:
                g["session_token"] = gtok
            if rtok:
                r["session_token"] = rtok
            cases.append({
                "name": f"{op[0]}/{vname}",
                "placeholder_credentials": g,
                "real_credentials": r,
                "placeholder": record(session, op, g),
                "real": record(session, op, r),
            })
    json.dump({"sdk": "botocore", "versions": {"botocore": botocore.__version__, "python": sys.version.split()[0]},
               "cases": cases}, sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
