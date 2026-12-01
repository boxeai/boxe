---
title: Console API
weight: 16
description: The local HTTP API between the console page and boxectl console.
---

# Console API

The HTTP API between the console page and `boxectl console` ([boxectl](../../reference/boxectl.md)). Both sides live in this repo and ship in one binary, so the contract changes with both in one commit; it exists so the two can be built and tested apart.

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
    writeEgressPolicy: Permission; writeIngressPolicy: Permission
    readEvents: Permission } }                       // readEvents: pods/log in boxe-system
                                                     // createSandbox, deleteSandbox: on boxe Sandboxes
  warnings: string[] }
```

### `GET /api/health`

```ts
{ state: "ok" | "degraded" | "closed"
  items: { name: string; ok: boolean; detail: string }[] }
```

Items: the EgressPolicy and IngressPolicy schema sentinels exist; each boxe Deployment and DaemonSet has all replicas ready; no Sandbox node carries `boxe.dev/not-enforcing`; the event follower is attached to every producer pod. `closed` when the EgressPolicy schema sentinel is missing (the gateway then denies all egress).

### `GET /api/overview?namespace=`

`namespace` empty means every namespace in the session.

```ts
{ running: number; other: number
  requests: number; blocked: number; wouldBlock: number          // since: below
  since: string                                                  // RFC 3339: the oldest event held
  policiesRejected: number
  series: { t: string; allowed: number; blocked: number; wouldBlock: number }[]   // per minute, last 60
  mostBlocked: { namespace: string; name: string; class?: string; template?: string; requests: number; blocked: number }[]  // top 8; as SandboxRow
  attention: { kind: "policy-conflict" | "secret-not-granted" | "secret-missing" | "no-egress" | "events-unavailable";
               title: string; detail: string; link?: string }[] }
```

`link` is a client route that opens the list with the item selected, such as `#policies/research/coding-agent`.

Names: `PolicyStatus.name` is the policy's name in a `SandboxSummary` (the CLI's shape) and `namespace/name` everywhere else; clients take the last segment. Rule numbers (`usedBy.rule`) are zero-based, as `rule.index` in decision events.

### Sandboxes

`GET /api/sandboxes?namespace=&q=&state=&class=&owner=me|all&blocked=1&sort=newest|oldest|name|blocked&page=0&size=50`

```ts
{ items: SandboxRow[]; total: number
  counts: { all: number; Running: number; Starting: number; Problem: number }   // after every filter but state
  mine: number; everyone: number }                                            // after namespace only
type SandboxRow = { namespace: string; name: string
  class?: string                 // a boxe Sandbox's spec.className
  template?: string              // a direct claim's: its warm pool's template
  state: "Running" | "Starting" | "Problem"; detail?: string   // why not Running
  creator: string; createdAt: string; requests: number; blocked: number }
```

There is a row per boxe Sandbox (`sandboxes.boxe.samueltorres.github.io`) and one per SandboxClaim written directly; a claim a boxe Sandbox controls is that Sandbox's row, not its own. For a boxe Sandbox, `class` is `spec.className` (there is no `template`) and `state` comes from the status `boxe-controller` wrote: `Running` when its phase is `Ready`, `Problem` when it is `Failed` (no claim made; `detail` is the `Claimed` condition's message), `Starting` otherwise, including a status for an older generation or none yet. For a direct claim, `state` is `Running` when the claim's one live pod is running and ready (its readiness is the Guest's own exec probe), `Problem` when more than one live pod carries the claim or the pod failed, `Starting` otherwise. The list reads only the caches; the Sandbox's own page (`GET /api/sandboxes/{namespace}/{name}`) is the full summary, certificate included. `q` matches name or creator, case-insensitive; `class` keeps the boxe Sandboxes of that class. Warm-pool Sandboxes nobody claimed are not rows; they are in `/api/warmpools`.

- `GET /api/sandboxes/{namespace}/{name}` → `SandboxSummary & { createdAt: string; ports: number[]; rowState: "Running" | "Starting" | "Problem"; stateDetail?: string }`. `SandboxSummary` is `boxectl sandbox get -o json`'s: for a boxe Sandbox (`kind: "Sandbox"`) its status as `boxe-controller` wrote it, with `phase`, `conditions` and `class` (its `template` is the one `boxe-controller` rendered, `boxe-<uid>`); else a directly written claim's, computed from the cluster (`kind: "SandboxClaim"`). `SandboxSummary.state` is the binding state (`Claimed`, `NotBound`, `Ambiguous`, ...); `rowState` is the list's state for the same Sandbox.
- `POST /api/sandboxes` `CreateSandbox` → `201` with the summary at once (no wait); the client polls `GET` until `bound` and `certificate.issued`. Writes a boxe Sandbox naming the class, as `boxectl sandbox create --no-wait` does (`sandboxcli.CreateSandbox`); `boxe-controller` renders its template and makes the claim.

  ```ts
  type CreateSandbox = { namespace: string; name: string; className: string    // required
    image?: string; command?: string[]; args?: string[]                         // command replaces ENTRYPOINT, args CMD
    env?: { name: string; value: string }[]; cpu?: string; memory?: string     // inside the class's bounds
    ports?: number[] }                                                          // the Sandbox's own TCP ports, at most 16
  ```

  The spec written has only `className`, `image`, `command`, `args`, `env`, `resources` and `ports`; any other field in the body is ignored, and no label or annotation is set. A body that is not JSON is `400 ConsoleError`. A bad name (not a DNS label) is `422 Invalid` (`field: "name"`); a missing team or class is `422 Invalid` (`field: "className"`). Before writing, the server checks the request against the class as the user can read it, as `boxectl` does, and refuses with `422` and `reason` the Sandbox condition reason: `ClassNotFound` or `ClassNotAccepted` (`field: "className"`), `ImageNotAllowed` (`image`), `ResourcesNotAllowed` (`resources`), `EnvNotAllowed` (`env`: a name the class or boxe's trust bundle sets), `PortsNotAllowed` (`ports`). The API server's own refusals keep their status: no `use` grant on the class is admission's `403 Forbidden`, with a message starting `admission refused the Sandbox:`.
- `DELETE /api/sandboxes/{namespace}/{name}` → `204`. Deletes the boxe Sandbox (in the foreground, so its claim goes with it), or a SandboxClaim written directly when there is no boxe Sandbox of that name, as `boxectl sandbox delete --no-wait`.
- `GET /api/warmpools?namespace=` → `{ namespace, name, template, replicas, ready }[]`. Hand-written pools and SandboxPools' warm pools: the empty pool `boxe-controller` renders for each class-made Sandbox (owned by the boxe Sandbox) is not listed.

### Decision events

- `GET /api/events/recent?namespace=&sandbox=<namespace>/<name>&limit=200` → `{ items: DecisionEvent[] }`, newest first.
- `GET /api/events/stream?namespace=&sandbox=` → `text/event-stream`, one `event: decision` per decision event as it is read, `data:` the event's JSON.

`DecisionEvent` is the [decision event](decision-event.md) record, unchanged, as JSON. The server keeps the last 20 000 events and reads the last hour of each producer's log when it starts. Events without `sandbox` are kept but match no `sandbox` filter.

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

The same five routes under `/api/ingresspolicies`, with `IngressPolicy` objects. `check` returns `invalid` from the engine's validation and `findings` (`port-not-declared`) for ports that no boxe Sandbox (its own `spec.ports`; selected through its class's labels, for classes the user can read) nor template in the namespace it selects declares.

### Sandbox Classes

Read-only. A `SandboxClass` is cluster-scoped and written only by platform admins; the console has no endpoint that writes one, and none for templates.

`GET /api/classes?namespace=<ns>` → `boxectl sandbox classes -n <ns> -o json`'s output (`internal/sandboxcli.Classes`), with the user's credentials. `namespace` is required (`422` without): which classes one may use is asked per namespace.

```ts
type ClassList = { namespace: string; canCreate?: boolean     // create on boxe Sandboxes in ns; absent when it could not be asked
  classes: SandboxClass[]; warnings: string[] }
type SandboxClass = { name: string; runtimeClassName: string
  level: "NonRoot" | "Root" | "Privileged"; addCapabilities: string[]
  image: string                    // the default image
  allowedImages: string[]          // ["*"]: any image; []: the default only
  cpu: string; memory: string; maxCPU: string; maxMemory: string   // max is the default when the class sets none
  labels: Record<string, string>   // what its Sandboxes' pods carry, boxe.dev/class included
  runAsUser?: number; runAsGroup?: number   // at level NonRoot only
  env: string[]                    // names the class sets
  disk?: string                    // "<size> at <mountPath>"
  accepted: "True" | "False" | "Unknown"; acceptedMessage?: string
  egressPolicies: PolicyStatus[]; ingressPolicies: PolicyStatus[]   // of ns, selecting labels
  warnings: string[] }
```

Only classes the user may `use` in the namespace are listed (a `SelfSubjectAccessReview` per class). When the API server cannot be asked, every class is listed and `warnings` says so.

### Credentials

`GET /api/credentials?namespace=`

```ts
{ secrets: { namespace: string; name: string
             visible: boolean                       // false: the console cannot see Secrets there; exists unknown
             exists: boolean
             usedBy: { policy: string; rule: number; header: string; key: string; uri: string
                       granted?: boolean }[] }[]     // granted: absent when the namespace policy is unreadable
  roles: { arn: string; namespace: string; usedBy: string[]; trustPolicy: string }[]   // trustPolicy: IAM JSON
  others: { uri: string; provider: string; usedBy: string[] }[]
  grants: { readable: boolean; reason?: string; grants: { [sandboxNamespace: string]: string[] } }
  issuer: string; audience: string }
```

Credentials are read from the policies' `effects`: every `credentialUri` in a `replaceHeaders` entry or in `resignAwsSigV4`. A `boxe-secret://k8s.boxe.dev/<namespace>/<secret>[/<key>]` URI is a Secret in `secrets`, in the URI's namespace, which need not be the policy's; `secrets` lists only the Secrets a policy names; `policy` is `<namespace>/<name>`. An `aws.boxe.dev/role/<ARN>` URI is a role in `roles`, under the policy's namespace. Any other URI (another provider, or one that does not parse) is in `others`, which the console cannot check. `sandboxJwt` entries and `sandboxToken` name no credential and are not listed.

`grants` is the k8s provider's namespace policy ([Credential Provider](credential-provider.md#the-namespace-policy)): ConfigMap `boxe-system/boxe-credprovider-k8s-namespace-policy`, watched and parsed with the provider's own parser, as namespace to Secret namespaces (a `secretSelector` is not shown), filtered to `namespace` when one is given. With no ConfigMap it is `readable` with no grants; `readable` is false when the user may not read that ConfigMap or it does not parse, and `reason` says why. The provider reads the ConfigMap at start, so an edit shows here before a restart applies it. `usedBy[].granted` is whether the table grants the policy's namespace the Secret's; the overview's attention list has `secret-not-granted` for each that is not.

Secrets come from metadata only. The issuer is the public OIDC issuer URL when the install publishes one, else `""`.
