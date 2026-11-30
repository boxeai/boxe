# Console API

The HTTP API between the console page and `boxectl console` (ADR 0007, P7.1). Both sides live in this repo and ship in one binary, so the contract changes with both in one commit; it exists so the two can be built and tested apart.

| Side | Who |
|---|---|
| Server | `internal/console`, in the `boxectl console` process |
| Client | `web/console` (built into `internal/console/ui/dist`) |

## Transport and session

- The server listens on `127.0.0.1` (default port chosen by the OS) and prints, and opens, `http://127.0.0.1:<port>/?t=<token>`. `<token>` is 32 random bytes, base64url.
- `GET /?t=<token>` with the right token sets cookie `boxe_console=<token>` (`HttpOnly`, `SameSite=Strict`, `Path=/`) and redirects to `/`. Any other request without that cookie gets `401` (`/api/...`) or a page saying to open the URL `boxectl console` printed.
- Every request whose `Host` is not `127.0.0.1:<port>` or `localhost:<port>` gets `421`.
- Every request with a method other than `GET` and `HEAD` must carry `X-Boxe-Console: 1`, or gets `403`. The server sends no CORS headers.
- Bodies are JSON (`Content-Type: application/json`), at most 1 MiB. Kubernetes objects travel as their JSON, unchanged.
- The page itself is served for any non-`/api` path (client-side routing uses the hash).

## Errors

Any `4xx` or `5xx` from `/api` has the body `{"error": {"message": string, "reason": string, "field": string?}}`. `reason` is the Kubernetes `StatusReason` when the API server refused (`Forbidden`, `NotFound`, `AlreadyExists`, `Conflict`, `Invalid`), or `ConsoleError`. `message` is written for a person, and never contains a Secret value.

## Shared shapes

```ts
type Ref = { namespace: string; name: string }
type Condition = { status: "True" | "False" | "Unknown"; reason?: string; message?: string }
type PolicyStatus = { name: string; mode?: "Enforce" | "Audit"; accepted: "True" | "False" | "Unknown";
                      reason?: string; message?: string; source: "status" | "computed"; ports?: number[] }
type Permission = { allowed: boolean; reason?: string }      // from SelfSubjectAccessReview
```

`SandboxSummary` is `internal/sandboxcli.Summary` as JSON (the shape `boxectl sandbox get -o json` prints).

## Endpoints

### `GET /api/session`

```ts
{ user: { username: string; groups: string[] }      // SelfSubjectReview
  context: string; server: string; version: string
  trustDomain: string; ingressDomain: string; ingressAudience: string   // installsettings; "" when unreadable
  namespaces: string[]                              // Teams the user can list boxe Sandboxes in
  can: { [namespace: string]: {
    createSandbox: Permission; deleteSandbox: Permission; exec: Permission
    writeEgressPolicy: Permission; writeIngressPolicy: Permission; writeTemplate: Permission
    readEvents: Permission } }                       // readEvents: pods/log in boxe-system
                                                     // createSandbox, deleteSandbox: on boxe Sandboxes (P8.1)
  warnings: string[] }
```

### `GET /api/health`

```ts
{ state: "ok" | "degraded" | "closed"
  items: { name: string; ok: boolean; detail: string }[] }
```

Items: the EgressPolicy and IngressPolicy schema sentinels exist; each boxe Deployment and DaemonSet has all replicas ready; no Sandbox node carries `boxe.dev/not-enforcing`; the event follower is attached to every producer pod. `closed` when an EgressPolicy sentinel is missing (the gateway denies all egress, D80).

### `GET /api/overview?namespace=`

`namespace` empty means every namespace in the session.

```ts
{ running: number; other: number
  requests: number; blocked: number; wouldBlock: number          // since: below
  since: string                                                  // RFC 3339: the oldest event held
  policiesRejected: number
  series: { t: string; allowed: number; blocked: number; wouldBlock: number }[]   // per minute, last 60
  mostBlocked: { namespace: string; name: string; template: string; requests: number; blocked: number }[]  // top 8
  attention: { kind: "policy-conflict" | "secret-not-enabled" | "secret-not-granted" | "secret-missing" | "no-egress" | "events-unavailable";
               title: string; detail: string; link?: string }[] }
```

`link` is a client route that opens the list with the item selected, such as `#policies/research/coding-agent`.

Names: `PolicyStatus.name` is the policy's name in a `SandboxSummary` (the CLI's shape) and `namespace/name` everywhere else; clients take the last segment. Rule numbers (`usedBy.rule`) are zero-based, as `rule.index` in decision events.

### Sandboxes

`GET /api/sandboxes?namespace=&q=&state=&template=&owner=me|all&blocked=1&sort=newest|oldest|name|blocked&page=0&size=50`

```ts
{ items: SandboxRow[]; total: number
  counts: { all: number; Running: number; Starting: number; Problem: number }   // after every filter but state
  mine: number; everyone: number }                                            // after namespace only
type SandboxRow = { namespace: string; name: string; template: string
  state: "Running" | "Starting" | "Problem"; detail?: string   // why not Running
  creator: string; createdAt: string; requests: number; blocked: number }
```

There is a row per boxe Sandbox (`sandboxes.boxe.samueltorres.github.io`, P8.1) and one per SandboxClaim written directly; a claim a boxe Sandbox controls is that Sandbox's row, not its own. For a boxe Sandbox, `template` is `spec.template` and `state` comes from the status `boxe-controller` wrote: `Running` when its phase is `Ready`, `Problem` when it is `Failed` (no claim made; `detail` is the `Claimed` condition's message), `Starting` otherwise, including a status for an older generation or none yet. For a direct claim, `state` is `Running` when the claim's one live pod is running and ready (its readiness is the Guest's own exec probe), `Problem` when more than one live pod carries the claim or the pod failed, `Starting` otherwise. The list reads only the caches; the Sandbox's own page (`GET /api/sandboxes/{namespace}/{name}`) is the full summary, certificate included. `q` matches name or creator, case-insensitive. Warm-pool Sandboxes nobody claimed are not rows; they are in `/api/warmpools`.

- `GET /api/sandboxes/{namespace}/{name}` → `SandboxSummary & { createdAt: string; ports: number[]; rowState: "Running" | "Starting" | "Problem"; stateDetail?: string }`. `SandboxSummary` is `boxectl sandbox get -o json`'s: for a boxe Sandbox (`kind: "Sandbox"`) its status as `boxe-controller` wrote it, with `phase` and `conditions`; else a directly written claim's, computed from the cluster (`kind: "SandboxClaim"`). `SandboxSummary.state` is the binding state (`Claimed`, `NotBound`, `Ambiguous`, ...); `rowState` is the list's state for the same Sandbox.
- `POST /api/sandboxes` `{namespace, name, template}` → `201` with the summary at once (no wait); the client polls `GET` until `bound` and `certificate.issued`. Writes a boxe Sandbox naming the template, as `boxectl sandbox create --no-wait` does (P8.1); `boxe-controller` makes the claim.
- `DELETE /api/sandboxes/{namespace}/{name}` → `204`. Deletes the boxe Sandbox (in the foreground, so its claim goes with it), or a SandboxClaim written directly when there is no boxe Sandbox of that name, as `boxectl sandbox delete --no-wait`.
- `GET /api/warmpools?namespace=` → `{ namespace, name, template, replicas, ready }[]`

### Decision events

- `GET /api/events/recent?namespace=&sandbox=<namespace>/<name>&limit=200` → `{ items: DecisionEvent[] }`, newest first.
- `GET /api/events/stream?namespace=&sandbox=` → `text/event-stream`, one `event: decision` per decision event as it is read, `data:` the event's JSON.

`DecisionEvent` is the record in `docs/contracts/decision-event.md`, unchanged, as JSON. The server keeps the last 20 000 events and reads the last hour of each producer's log when it starts. Events without `sandbox` are kept but match no `sandbox` filter.

### Explain

`POST /api/explain`

```ts
// request
{ namespace: string; labels: Record<string,string>; request: string   // "GET https://host/path" or "TLS host:port"
  asEnforce?: boolean
  draft?: EgressPolicy }       // replaces the policy with its namespace and name, or adds it
// response: the JSON `boxectl explain -o json` prints, over the cluster's EgressPolicies
```

### Egress Policies

- `GET /api/egresspolicies?namespace=&labels=` → `{ object: EgressPolicy; status: PolicyStatus; selects: number }[]` (`selects`: running Sandboxes it selects). With `labels` (`k=v,...`, needs `namespace`), only the policies that would select a Sandbox in `namespace` with those labels, as the gateway selects them.
- `GET /api/egresspolicies/{namespace}/{name}` → the same item.
- `POST /api/egresspolicies/check` `{object: EgressPolicy, original?: Ref}` →
  `{ invalid: { field: string; message: string }[]; findings: { code: string; severity: "error"|"warning"|"info"; message: string }[]; yaml: string }`.
  `invalid` is what the API server would refuse (schema and CEL). `findings` is `boxectl lint` over the cluster's policies with this one in place of `original` (or added), so conflicts and shadowing with existing policies are reported.
- `POST /api/egresspolicies` `{object}` → `201` item. `PUT /api/egresspolicies/{namespace}/{name}` `{object}` (with `metadata.resourceVersion`; `409` if stale) → item. `DELETE` → `204`.

### Ingress Policies

The same five routes under `/api/ingresspolicies`, with `IngressPolicy` objects. `check` returns `invalid` from the engine's validation and `findings` for ports no selected template declares.

### Templates

```ts
type TemplateSpec = { namespace: string; name: string; description: string
  profile: string                  // boxe.dev/profile
  image: string; memory: string; cpu: string; ports: number[]
  docker: boolean; aws?: { region: string }
  env: { name: string; value: string }[]
  readiness: string[]              // exec command
  warmPool: number }
type TemplateItem = { spec: TemplateSpec | null      // null: not written by the console; edit as YAML only
  template: object; warmPool: object | null
  running: number; ready: number
  egressPolicies: PolicyStatus[]; ingressPolicies: PolicyStatus[] }
```

- `GET /api/templates?namespace=` → `TemplateItem[]`
- `POST /api/templates/render` `{spec}` → `{ template: object; warmPool: object; yaml: string; invalid: {field,message}[]; warnings: {field,message}[] }`. Every line boxe needs in every template (runtime class, `networkPolicyManagement: Unmanaged`, no service account token, Sandbox-node placement, the trust bundle and its variables, an exec readiness probe) is added by the server, never by the page.
- `POST /api/templates` `{spec}` → `201` item; `PUT /api/templates/{namespace}/{name}` `{spec}` → item; `DELETE` → `204` (deletes the warm pool, then the template).

The console marks templates it writes with annotation `boxe.dev/console-spec` (the `TemplateSpec` as JSON), which is how `spec` is read back.

### Credentials

`GET /api/credentials?namespace=`

```ts
{ secrets: { namespace: string; name: string
             visible: boolean                       // false: the console cannot see Secrets there; exists, enabled unknown
             exists: boolean; enabled: boolean
             usedBy: { policy: string; rule: number; header: string; key: string; uri: string
                       granted?: boolean }[] }[]     // granted: absent when the grant table is unreadable
  roles: { arn: string; namespace: string; usedBy: string[]; trustPolicy: string }[]   // trustPolicy: IAM JSON
  others: { uri: string; provider: string; usedBy: string[] }[]
  grants: { readable: boolean; reason?: string; grants: { [sandboxNamespace: string]: string[] } }
  issuer: string; audience: string }
```

Credentials are read from the policies' `effects` (P5.9, ADR 0006): every `credentialUri` in a `replaceHeaders` entry or in `resignAwsSigV4`. A `boxe-secret://k8s.boxe.dev/<namespace>/<secret>[/<key>]` URI is a Secret in `secrets`, in the URI's namespace, which need not be the policy's; `policy` is `<namespace>/<name>`. An `aws.boxe.dev/role/<ARN>` URI is a role in `roles`, under the policy's namespace. Any other URI (another provider, or one that does not parse) is in `others`, which the console cannot check. `sandboxJwt` entries and `sandboxToken` name no credential and are not listed.

`grants` is the k8s provider's grant table (ConfigMap `boxe-system/boxe-credprovider-k8s-grants`, D91), watched by name and parsed with the provider's own parser, filtered to `namespace` when one is given. A missing ConfigMap grants nothing and is `readable` with no grants; `readable` is false when the user may not read it, and `reason` says why. `usedBy[].granted` is whether the table grants the policy's namespace the Secret's; the overview's attention list has `secret-not-granted` for each that is not.

Secrets come from metadata only. The issuer is the public OIDC issuer URL when the install publishes one, else `""`.
