// Record requests made by the AWS SDK for JavaScript v3 for the sigv4
// round-trip tests. Each operation runs twice, once with Placeholder
// credentials and once with the "real" ones (also fake), through a request
// handler that captures the request and answers 200 without touching the
// network. Writes the fixture JSON to stdout (../../sdk/js.json). Run it with
// ../run.sh.
import { readFileSync } from "node:fs";
import { Readable } from "node:stream";

import { DynamoDBClient, GetItemCommand } from "@aws-sdk/client-dynamodb";
import { EC2Client, DescribeInstancesCommand } from "@aws-sdk/client-ec2";
import { IAMClient, ListUsersCommand } from "@aws-sdk/client-iam";
import { LambdaClient, ListFunctionsCommand } from "@aws-sdk/client-lambda";
import { Route53Client, ListHostedZonesCommand } from "@aws-sdk/client-route-53";
import {
  S3Client, PutObjectCommand, GetObjectCommand, ListObjectsV2Command, HeadObjectCommand,
  DeleteObjectsCommand, CreateMultipartUploadCommand, UploadPartCommand,
} from "@aws-sdk/client-s3";
import { STSClient, GetCallerIdentityCommand } from "@aws-sdk/client-sts";
// The same helpers @smithy/node-http-handler uses to build the request target.
import { buildQueryString, HttpResponse } from "@smithy/core/protocols";

// Never test/test: the AWS simulator the e2e suites use treats that pair as admin.
const PLACEHOLDER = { access_key_id: "AKIDBOXEPLACEHOLDER", secret_access_key: "boxe-placeholder-secret-not-a-real-key" };
const PLACEHOLDER_TOKEN = "boxe-placeholder-session-token";
const REAL = { access_key_id: "AKIAIOSFODNN7EXAMPLE", secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" };
const REAL_TOKEN = "FwoGZXIvYXdzEXAMPLE//////////wEaDEXAMPLESESSIONTOKEN+/==";

const VARIANTS = [
  ["role", null, REAL_TOKEN],
  ["static", null, null],
  ["guest-token-role", PLACEHOLDER_TOKEN, REAL_TOKEN],
  ["guest-token-static", PLACEHOLDER_TOKEN, null],
];

async function readBody(body) {
  if (body == null) return Buffer.alloc(0);
  if (typeof body === "string") return Buffer.from(body);
  if (body instanceof Uint8Array) return Buffer.from(body);
  if (typeof body[Symbol.asyncIterator] === "function") {
    const chunks = [];
    for await (const c of body) chunks.push(Buffer.from(c));
    return Buffer.concat(chunks);
  }
  throw new Error("unknown body type " + typeof body);
}

function capturingHandler(captured) {
  return {
    async handle(request) {
      const body = await readBody(request.body);
      // The same request-target construction as @smithy/node-http-handler.
      let path = request.path;
      const qs = buildQueryString(request.query || {});
      if (qs) path += "?" + qs;
      const port = request.port ? ":" + request.port : "";
      captured.push({
        method: request.method,
        url: `${request.protocol}//${request.hostname}${port}${path}`,
        headers: Object.entries(request.headers),
        body_base64: body.toString("base64"),
      });
      return { response: new HttpResponse({ statusCode: 200, headers: {}, body: Readable.from([]) }) };
    },
    updateHttpClientConfig() {},
    httpHandlerConfigs() { return {}; },
  };
}

// amz-sdk-invocation-id is random and signed; pin it so both runs match.
function pinInvocationId(client) {
  client.middlewareStack.addRelativeTo((next) => async (args) => {
    if (args.request?.headers?.["amz-sdk-invocation-id"]) {
      args.request.headers["amz-sdk-invocation-id"] = "00000000-0000-4000-8000-000000000000";
    }
    return next(args);
  }, { relation: "after", toMiddleware: "retryMiddleware", name: "pinInvocationId" });
  return client;
}

const s3 = (cfg) => ["s3", S3Client, cfg];
const OPS = [
  ["s3-put-object", s3({}), () => new PutObjectCommand({ Bucket: "boxe-fixtures", Key: "dir/hello world+ü~!.txt",
    Body: "hello, world\n", ContentType: "text/plain", Metadata: { note: "  spaced   value  " } })],
  ["s3-put-object-unseekable", s3({}), () => new PutObjectCommand({ Bucket: "boxe-fixtures", Key: "stream.bin",
    Body: Readable.from([Buffer.alloc(9000, "x")]), ContentLength: 9000 })],
  ["s3-get-object", s3({}), () => new GetObjectCommand({ Bucket: "boxe-fixtures", Key: "a/b c/d%e.txt", Range: "bytes=0-9",
    ResponseContentType: "text/plain; charset=utf-8", ResponseContentDisposition: 'attachment; filename="x y.txt"' })],
  ["s3-list-objects-v2", s3({}), () => new ListObjectsV2Command({ Bucket: "boxe-fixtures", Prefix: "a b/ü", Delimiter: "/",
    MaxKeys: 7, StartAfter: "a b/=&?", EncodingType: "url" })],
  ["s3-list-objects-path-style", s3({ forcePathStyle: true }), () => new ListObjectsV2Command({ Bucket: "boxe-fixtures",
    Prefix: "p/", FetchOwner: true })],
  ["s3-get-object-dualstack", s3({ useDualstackEndpoint: true }), () => new GetObjectCommand({ Bucket: "boxe-fixtures", Key: "k" })],
  ["s3-head-object-fips", s3({ useFipsEndpoint: true, region: "us-east-1" }), () => new HeadObjectCommand({ Bucket: "boxe-fixtures", Key: "k" })],
  ["s3-delete-objects", s3({}), () => new DeleteObjectsCommand({ Bucket: "boxe-fixtures",
    Delete: { Objects: [{ Key: "one" }, { Key: "two" }] } })],
  ["s3-create-multipart-upload", s3({}), () => new CreateMultipartUploadCommand({ Bucket: "boxe-fixtures", Key: "big.bin" })],
  ["s3-upload-part", s3({}), () => new UploadPartCommand({ Bucket: "boxe-fixtures", Key: "big.bin", UploadId: "up/load+id",
    PartNumber: 2, Body: Buffer.alloc(4096, "y") })],
  ["sts-get-caller-identity", ["sts", STSClient, {}], () => new GetCallerIdentityCommand({})],
  ["sts-get-caller-identity-fips", ["sts", STSClient, { useFipsEndpoint: true, region: "us-east-1" }], () => new GetCallerIdentityCommand({})],
  ["sts-get-caller-identity-global", ["sts", STSClient, { useGlobalEndpoint: true, region: "us-east-1" }], () => new GetCallerIdentityCommand({})],
  ["dynamodb-get-item", ["dynamodb", DynamoDBClient, {}], () => new GetItemCommand({ TableName: "boxe", Key: { pk: { S: "a b" } } })],
  ["ec2-describe-instances", ["ec2", EC2Client, {}], () => new DescribeInstancesCommand({
    Filters: [{ Name: "tag:Name", Values: ["b", "a", "a b"] }, { Name: "instance-state-name", Values: ["running"] }],
    InstanceIds: ["i-2", "i-1"] })],
  ["lambda-list-functions", ["lambda", LambdaClient, {}], () => new ListFunctionsCommand({ MaxItems: 5, Marker: "m/+ =" })],
  ["iam-list-users", ["iam", IAMClient, {}], () => new ListUsersCommand({ PathPrefix: "/team/" })],
  ["route53-list-hosted-zones", ["route53", Route53Client, {}], () => new ListHostedZonesCommand({ MaxItems: 3 })],
];

async function record([name, [, Client, cfg], command], creds) {
  const captured = [];
  const client = pinInvocationId(new Client({
    region: "us-west-2",
    ...cfg,
    credentials: { accessKeyId: creds.access_key_id, secretAccessKey: creds.secret_access_key, sessionToken: creds.session_token },
    maxAttempts: 1,
    requestHandler: capturingHandler(captured),
  }));
  try {
    await client.send(command());
  } catch {
    // the empty 200 often fails to parse; only the request matters
  }
  if (captured.length !== 1) throw new Error(`${name}: captured ${captured.length} requests`);
  return captured[0];
}

const versions = { node: process.versions.node };
for (const p of ["@aws-sdk/client-s3", "@aws-sdk/client-sts", "@aws-sdk/client-dynamodb", "@aws-sdk/client-ec2",
  "@aws-sdk/client-lambda", "@aws-sdk/client-iam", "@aws-sdk/client-route-53", "@smithy/core",
  "@smithy/node-http-handler", "@smithy/signature-v4"]) {
  versions[p] = JSON.parse(readFileSync(new URL(`./node_modules/${p}/package.json`, import.meta.url))).version;
}
const cases = [];
for (const op of OPS) {
  for (const [vname, gtok, rtok] of VARIANTS) {
    const g = { ...PLACEHOLDER, ...(gtok ? { session_token: gtok } : {}) };
    const r = { ...REAL, ...(rtok ? { session_token: rtok } : {}) };
    cases.push({ name: `${op[0]}/${vname}`, placeholder_credentials: g, real_credentials: r,
      placeholder: await record(op, g), real: await record(op, r) });
  }
}
process.stdout.write(JSON.stringify({ sdk: "aws-sdk-js-v3", versions, cases }, null, 2) + "\n");
