# Ingress gateway

What a Caller sends to reach a Sandbox's port through `boxe-ingress`, how it is authenticated, what the Guest receives, and every refusal. Built in P4.4 for Services and Sandboxes; People are P4.5.

| Side | Who | Role |
|---|---|---|
| Client | A Caller: a Service (a pod with a component certificate) or another Sandbox (through the Egress Gateway, which attaches its Sandbox Token, P4.6) | Sends HTTPS to the Sandbox's hostname |
| Server | `boxe-ingress` (`deploy/boxe/boxe-ingress.yaml`): Envoy, with `boxe-ingress-extproc run` as its `ext_proc` and `boxe-ingress-extproc certs` as its certificate minter | Authenticates, decides ([ingress decision](ingress-decision.md)), delivers ([ingress delivery](ingress-delivery.md)) |
| Receiver | The Guest's server on the Sandbox port | Gets the request with one verified-Caller header |

Code: `internal/ingress`, `cmd/boxe-ingress-extproc`.

## Hostnames

| Sandbox | Hostname |
|---|---|
| Claimed (`spiffe://<td>/ns/<ns>/sandbox/<claim>`) | `<port>-<claim>.<namespace>.<ingress-domain>` |
| Direct (`spiffe://<td>/ns/<ns>/direct/<name>`) | `<port>-<name>.direct.<namespace>.<ingress-domain>` |

- `<sandbox>` is the Sandbox's identity name ([sandbox binding](sandbox-binding.md#result)): the claim's name for a Claimed Sandbox, the Sandbox's own name for a Direct one. It is the last segment of its SPIFFE ID, and the `direct` label plays the part of the SPIFFE ID's `/direct/` segment.
- **No collisions.** Within a namespace, claim names are unique and Sandbox names are unique; a claim and a directly created Sandbox may share a name, but their hostnames have a different number of labels, so they never share one. A namespace called `direct` is not ambiguous either: `8080-x.direct.<domain>` is claim `x` in namespace `direct`, `8080-x.direct.direct.<domain>` is Direct Sandbox `x` in it. A generated Sandbox name of a claimed Sandbox (`coding-dcxp8`) is never a hostname; a warm-pool Sandbox with no claim has no hostname that reaches it (refused `sandbox_not_claimed`).
- `<port>` is decimal 1–65535 without leading zeros; the label `<port>-<sandbox>` must be a DNS label (at most 63 characters), and `<sandbox>` a DNS-1123 label. A claim or Sandbox whose name contains a dot, or is too long for the label, has no hostname (provisional: names are not otherwise restricted).
- Hostnames compare case-insensitively. A trailing dot, extra labels or anything else outside the two forms is not a hostname of the scheme.
- `<ingress-domain>` is per install (`--ingress-domain`, default `sandboxes.internal`). DNS for it, pointing at the `boxe-ingress` Service, is the install's business (in-cluster Callers in the e2e dial the Service and send the hostname as SNI and `Host`).

The port in the hostname is the Sandbox port. The port of the URL (`:443`) only reaches the gateway.

## Transport and certificates

| Item | Value |
|---|---|
| Address | Service `boxe-ingress.<install-ns>.svc`, port 443 (Envoy `:8443`), two replicas |
| TLS | 1.2 or 1.3. ALPN `h2` and `http/1.1`. Session resumption off (every handshake is full) |
| SNI | Required, and must be a hostname of the scheme: the gateway mints its leaf for exactly that name. Without one, or with any other, the handshake fails |
| Server certificate | One leaf per hostname, minted on demand (Envoy's on-demand certificate selector, delta SDS from `boxe-ingress-extproc certs`): P-256, 15 minutes, `serverAuth`, DNS SAN the hostname. Issued by the **ingress serving CA**, Secret `boxe-ingress-serving-ca`, created by Job `boxe-ingress-init` (never overwritten) and published as ClusterTrustBundle `boxe.dev:ingress-serving:primary`, signer `boxe.dev/ingress-serving`. Callers trust it with a `clusterTrustBundle` projection of that signer. The CA's root is **name-constrained** to the ingress domain (below). Minting is bounded (below) |
| Client certificate | Optional. If presented it must chain to the component trust bundle (signer `boxe.dev/component-identity`) or the handshake fails: a Sandbox Certificate, or any other CA's certificate, never gets as far as HTTP |
| `Host` / `:authority` | Its host part must equal the SNI (`421`, `host_sni_mismatch`), so a connection made for one Sandbox never carries a request for another (HTTP/2 coalescing included) |

Why a leaf per hostname and not a wildcard: a certificate wildcard covers exactly one label, and the scheme has two (`<port>-<sandbox>` and `<namespace>`) or three below the domain, so `*.<ingress-domain>` matches no hostname of it, and per-namespace wildcards (`*.<ns>.<domain>`, `*.direct.<ns>.<domain>`) would need a certificate per namespace anyway. With a public CA in production the same Envoy listener can take per-namespace wildcards from files instead (phase 6). The minter certifies a name by its syntax alone, never by whether the Sandbox exists, so a TLS handshake reveals nothing about Sandboxes.

### Serving CA name constraint (D60)

`boxe-ingress-extproc init --ingress-domain=<domain>` creates the root with a critical X.509 Name Constraints extension: the only permitted DNS subtree is `<ingress-domain>` (the domain and every name under it), and all of `0.0.0.0/0` and `::/0` are excluded. A leaf the CA signs for any other name or for an IP address fails verification in every client that enforces constraints on trust anchors (Go, OpenSSL, BoringSSL; RFC 5280 leaves it optional for trust anchors, so a Caller on another TLS stack should check). Trusting the bundle therefore never lets the serving CA vouch for a host outside the ingress domain, even if its key leaks.

An existing Secret is never overwritten, so a pool whose **active** CA is not constrained to exactly `<ingress-domain>` (one made before P4.4b, or for another domain) is refused:

| Who | With an unconstrained active CA |
|---|---|
| `init` | Exits with an error naming the CA and the domain; the trust bundle is not republished |
| `certs` | Refuses to start; if a reloaded pool is unconstrained, refuses every mint (`ca_unconstrained`) and reports not ready |

`--allow-unconstrained-ca` on both overrides this (logged as a warning); it is for a deliberate, temporary exception, not the default. Rotation for an install made before P4.4b (no released install exists; dev clusters only): delete Secret `boxe-ingress-serving-ca`, re-run Job `boxe-ingress-init` (it creates a constrained pool and replaces the ClusterTrustBundle's roots), then `kubectl rollout restart deploy/boxe-ingress`, so Envoy drops leaves of the old CA; Callers pick up the new root with their bundle projection. A rotation that keeps the old root trusted while leaves age out (the pool's add/switch/remove steps, `internal/localca`) is not automated.

### Minting limits (D60)

Per replica, in `boxe-ingress-extproc certs` (`internal/certminter`):

| Item | Value |
|---|---|
| Live leaves | At most `--max-leaves` (default 1024) names hold an unexpired leaf. Past it a **new** name is refused (`cap_reached`): no leaf is evicted, because Envoy keeps every leaf it was served until its resource TTL whatever the minter forgets, so eviction would not bound Envoy's memory and would let a flood push out hostnames in use |
| New names | Token bucket, `--new-name-rate` (default 1/s) and `--new-name-burst` (default 64). Past it: `rate_limited`. The defaults admit at most 64 + 1 × 900 = 964 names per leaf lifetime, under the cap. Each live leaf holds one SDS stream open to the minter; refused names hold none |
| Renewals and hits | A name that still holds a live leaf is not a new name: a cache hit, or a re-mint once two thirds of the leaf's life remain no longer, is never rate limited or capped |
| Concurrency | No lock is held across key generation or signing; mints of different names run in parallel, requests for the same name share one mint, and each name on an SDS stream is answered as soon as it is ready. Leaves signed within an hour share one P-256 serving key (rotated hourly), so a mint is one signature |
| Cache | Map plus list in mint order: O(1) lookup; expired leaves dropped from the old end |
| Refused name | Envoy is sent the name as removed and fails that handshake. Refusals a Caller can cause at will (`not_dns_name`, `not_allowed`, `rate_limited`, `cap_reached`) are counted, logged only at debug |

`certs` serves `:9092/metrics`: `boxe_ingress_certs_mints_total`, `boxe_ingress_certs_cache_hits_total`, `boxe_ingress_certs_refusals_total{reason}` (`not_dns_name`, `not_allowed`, `rate_limited`, `cap_reached`, `no_ca`, `ca_unconstrained`, `error`) and `boxe_ingress_certs_live_leaves`.

The limits are existence-blind, like the name filter: they cannot prefer hostnames of live Sandboxes without telling an unauthenticated client which exist. So while a flood keeps the new-name bucket empty, a hostname **not yet seen** by that replica (or idle past its leaf's expiry) can be refused like any junk name and its Caller must retry; hostnames in use keep their leaves and renewals. When the flood stops, a new name succeeds within `1/rate` seconds.

## Callers

Each request is authenticated by exactly one credential. Two of them is a refusal, never resolved by precedence.

| Caller | Credential | Verified | Becomes |
|---|---|---|---|
| Service | The TLS client certificate | Chains to the component trust bundle (again, in the `ext_proc`, from the leaf Envoy verified), valid now, `clientAuth`, and its one URI SAN is exactly `spiffe://<td>/ns/<namespace>/sa/<service-account>` of this trust domain | `Caller.Service{SPIFFEID}` |
| Sandbox | Header `boxe-sandbox-token`, exactly once: a [Sandbox Token](sandbox-token.md) | See below | `Caller.Sandbox{...}` from the live Sandbox |
| Person | (P4.5) | — | Refused `caller_unauthenticated` until P4.5 implements the seam (`ingress.PersonAuthenticator`) |

A Sandbox Token is accepted when, in order:

1. The issuer's keys are loaded: the gateway fetches `<issuer>/.well-known/openid-configuration` over HTTPS (server certificate verified against the issuer serving CA's ClusterTrustBundle, signer `boxe.dev/token-issuer`), checks its `issuer`, then fetches `jwks_uri` (which must be under the issuer). It refreshes every 60 s and, at most every 10 s, when a token names an unknown `kid`; a failed fetch keeps the last good set. None ever loaded: `503`, `token_keys_unavailable`.
2. `sandboxtoken.Verify`: `typ` `JWT`, `alg` RS256, a known `kid`, the signature, `iss` the configured issuer (`--token-issuer`), `nbf <= now < exp`, lifetime 5–60 minutes, required claims. Expired: `token_expired`. **Audience** `boxe-ingress` exactly (`--token-audience`): otherwise `token_wrong_audience`. Anything else: `token_invalid`.
3. `sub` is a Sandbox SPIFFE ID of this trust domain, its namespace equals the `sandbox.boxe.dev` claim's, and it names the claim (`/sandbox/<claimName>`, with a `claimUID`) or the Sandbox (`/direct/<sandboxName>`, no claim). Otherwise `token_invalid`.
4. The live Sandbox `namespace/sandboxName` exists (`caller_sandbox_not_found`: deleted) with the token's `sandboxUID` (`caller_sandbox_uid_mismatch`: re-created under the same name); its pod's [binding](sandbox-binding.md) is `Claimed` or `Direct` and active (`caller_sandbox_no_identity`), with the token's SPIFFE ID and claim UID (`caller_sandbox_uid_mismatch`: the claim was re-created). The Caller's labels are that binding's selection labels.

Since a token cannot be revoked (sandbox-token.md), step 4 is what stops a token outliving its Sandbox. The Egress Gateway must strip any `boxe-sandbox-token` the Guest sends and attach its own (P4.6); the Ingress Gateway never forwards one.

## What the gateway checks, on every request

In this order; the first failure decides and nothing after it runs. Every refusal is answered by the gateway itself: **no node is contacted**.

| # | Check | Refusal (the Caller sees) |
|---|---|---|
| 1 | A method other than `CONNECT`, exactly one `:authority` | `400`, `request_malformed` |
| 2 | `:authority`'s host equals the SNI | `421`, `host_sni_mismatch` |
| 3 | The Caller, above. Before anything about the target is looked up, so an unauthenticated Caller learns nothing about which Sandboxes or ports exist | `401` (`caller_unauthenticated`, `caller_ambiguous`, `certificate_invalid`, `token_invalid`, `token_expired`, `token_wrong_audience`), `503` (`token_keys_unavailable`), `403` (`caller_sandbox_*`) |
| 4 | The hostname parses. By its syntax and the configured domain alone (`ingress.ParseHost`, a pure function): no cache is read | `404`, `host_unknown` |
| 5 | The Pod, Sandbox and Node caches are synced and their watches not failing | `503`, `identity_state_unknown` |
| 6 | The IngressPolicy cache is synced and its watch not failing. Before the target is looked up (D66), so a `503` never depends on whether the target exists | `503`, `policy_unknown` |
| 7 | The hostname resolves to one live pod whose binding is `Claimed` (claimed form) or `Direct` (direct form) with that identity name. Unclaimed and Ambiguous targets are refused here, before any policy is read (D8) | `403`, `not_allowed` (event: `sandbox_not_found`, `sandbox_not_claimed`, `binding_ambiguous`, `pod_not_active`) |
| 8 | `ingresspolicy.Decide` allows the Caller on the port, with the target's selection labels and creator stamp | `403`, `not_allowed` (event: `no_ingress_policy`, `caller_not_allowed`, `ingress_policy_invalid`) |
| 9 | The port is a TCP `containerPort` of the target pod's containers (`sandboxport.Exposes`, the function `boxe-node` uses, D26). After the decision, so it tells nothing to a Caller the rules do not admit; a port a rule names but the template does not declare is refused | `403`, `port_not_exposed` |
| 10 | The pod's node has an IPv4 `InternalIP` | `503`, `sandbox_unreachable` |

**One answer before admission (D66).** For a well-formed hostname and an authenticated Caller, every refusal at steps 7 and 8 is the same response, byte for byte apart from `x-request-id`: `403`, `boxe-deny-reason: not_allowed`, body `not_allowed` and a newline. Whether the Sandbox exists, has an identity, or has a policy, and whether that policy is invalid or simply does not admit the Caller, cannot be told apart on the wire. The decision event, the log line and the metrics keep the precise reason. Each of these paths reads only the in-memory caches (none does I/O another does not), and none is delayed artificially. Only a Caller admitted on the port (step 8 passed) learns `port_not_exposed` or `sandbox_unreachable` (D62).

Then the request is forwarded: one HTTP/2 CONNECT to `boxe-node:9444` on that node ([ingress delivery](ingress-delivery.md)), carrying this one request as HTTP/1.1 to the Guest's port. If the node refuses the CONNECT or cannot be reached, the Caller gets `502`, `delivery_failed` (the node's own decision event says why; the gateway does not retry).

Refusals carry `boxe-deny-reason: <reason>` and a body of the reason and a newline, where the reason is the wire reason of the table above (`not_allowed` for steps 7 and 8; the event's reason otherwise). Every response, refusals included, carries `x-request-id`: the gateway's request ID, also in the decision event. If the `ext_proc` is unreachable Envoy answers `503` (`extproc_unavailable` in its own event).

## What the Guest receives

- The request, as HTTP/1.1, from the node's address (the TCP peer is never the Caller).
- **`boxe-caller`**, exactly once, set by the gateway: an [RFC 8941](https://www.rfc-editor.org/rfc/rfc8941) dictionary naming the verified Caller.

  | Caller | Value |
  |---|---|
  | Service | `kind=service, spiffe-id="spiffe://boxe.local/ns/ci/sa/runner"` |
  | Sandbox | `kind=sandbox, spiffe-id="spiffe://boxe.local/ns/research/sandbox/alice-1", sandbox-uid="7307c1a2-..."` |

  Members may be added (P4.5 adds `kind=person`); a Guest must ignore members it does not know.
- **Removed before forwarding** (case-insensitive): every header whose name starts with `boxe-` or `x-boxe-` (so every `boxe-` header the Guest sees is the gateway's, and a Sandbox Token never reaches a Guest, where it could be replayed), `x-auth-request-*`, `x-remote-*`, `x-ssl-client-*`, `x-forwarded-client-*`, and `x-forwarded-client-cert`, `x-forwarded-user`, `x-forwarded-email`, `x-forwarded-groups`, `x-forwarded-preferred-username`, `x-forwarded-access-token`, `x-client-cert`, `x-client-verify`, `x-spiffe-id`, `x-user`, `x-email`, `x-userinfo`, `remote-user`, `x-authenticated-user`, `x-authenticated-userid`, `x-jwt-payload`, `x-jwt-claims`, the `x-amzn-oidc-*` and `x-goog-authenticated-user-*` pair, and `x-ms-client-principal*` (`ingress.Stripped`). The Caller's `x-request-id` is replaced by the gateway's; `x-forwarded-for` is the address the gateway saw (Envoy `use_remote_address`).
- Everything else, `Authorization` and `Cookie` included, passes unchanged: it belongs to the Caller's protocol with the Guest's application. (P4.5 decides what happens to a Person's own login credential.)

A Guest that makes its own decisions trusts `boxe-caller` only, and only because nothing else can reach its port (architecture section 8).

## Timeouts

| Item | Value |
|---|---|
| Stream idle timeout (Caller side, HCM) | 3600 s. The one idle limit on a delivered stream (D27), together with the delivery leg's `tcp_proxy` `idle_timeout`, also 3600 s; `boxe-node` has none. Per install: change both together in `deploy/boxe/boxe-ingress.yaml` |
| Route timeout | None (`0s`): a response may stream for as long as it is not idle |
| Request headers | 10 s |
| Idle Caller connection | Closed after 300 s with no request |
| `ext_proc` | 2 s per message; past it, `503` |

## Decision events and metrics

One [decision event](decision-event.md) per request decided, stage `ingress`, component `ingress-gateway`, written by `boxe-ingress-extproc` on stdout. A refusal's event is written when it is decided. An allow's event is written when the delivery leg's CONNECT is answered, so that it carries the node's `delivery_id`: one forwarded request is one `ingress` event and one `delivery` event, joined on it.

`boxe-ingress-extproc` serves `:9091/metrics`: `boxe_decisions_total{component="ingress-gateway"}` and the event counters, `boxe_ingress_token_keys` (issuer keys loaded), `boxe_ingress_token_key_fetch_errors_total`, `boxe_ingress_delivery_records_total{result}` and `boxe_ingress_delivery_log_lag_bytes`. Envoy's stats are on `:15021/stats/prometheus`.

## Known limitations (P4.4)

- HTTP/1.1 to the Guest only; WebSocket upgrades and Guests serving h2c are P4.6.
- One CONNECT per forwarded request: a Caller's keep-alive connection is not mirrored to the Guest.
- The serving-certificate minter certifies any syntactically valid hostname under the domain, within the minting limits above; during a sustained flood of new names, a hostname a replica has not yet certified can be refused until the flood stops (the limits are existence-blind).
- People (P4.5) are refused.
