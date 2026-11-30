# Operator guide

For whoever runs a boxe install: rotating its keys and CAs, reading its decision events and metrics, upgrading it, writing the SandboxClasses Sandboxes are made from, and the DNS it needs. Install first with [the install guide](install.md). Wire formats are in [`docs/contracts/`](contracts/README.md), which win over this guide on detail.

Commands assume `kubectl` is pointed at the cluster and run from a checkout of this repository. boxe's components run in namespace `boxe-system`.

## Keys and CAs

boxe holds every key in a Secret in `boxe-system`, created once by an init Job that never overwrites an existing Secret. The CA Secrets hold a `localca` pool: several CAs, one active for signing, all published as trusted, so the code can rotate without restarts by adding a CA, waiting, switching, waiting and removing the old one (`internal/localca`). **Only the Sandbox Token signing keys have a command for that today.** For every other key below, what exists is stated plainly, including where nothing does.

| Key or CA | Secret | Signs | Trusted by | Rotation today |
|---|---|---|---|---|
| Sandbox Token signing keys | `boxe-identity-token-keys` | Sandbox Tokens (RS256) | boxe-ingress, boxe-credprovider-aws's relying parties (AWS STS), anyone reading the JWKS | **Supported**: `boxe-identity keys` |
| Sandbox CA | `boxe-identity-ca` | Sandbox Certificates (1 hour) | boxe-egress, as its only client CA (ClusterTrustBundle `boxe.dev:sandbox-identity:primary`) | No command; no overlapping rotation |
| Token issuer serving CA | `boxe-identity-issuer-ca` | the issuer's HTTPS leaf (24 hours) | boxe-ingress, the simulator, relying parties (`boxe.dev:token-issuer:primary`) | No command; no overlapping rotation |
| Component CA | `boxe-podcert-ca` | every component's PodCertificate (24 hours) | every component (`boxe.dev:component-identity:primary`) | No command; no overlapping rotation |
| Ingress serving CA | `boxe-ingress-serving-ca` | per-hostname ingress leaves (15 minutes) | every Caller (`boxe.dev:ingress-serving:primary`) | Replace only (outage for Callers), below |
| People session key | `boxe-ingress-session-key` | People's login state and session cookies | boxe-ingress itself | Replace only (everyone logs in again), below |
| Egress MITM CA | `boxe-egress-mitm-ca` | leaves the Guest sees on inspected TLS (15 minutes) | every Guest (`boxe.dev:egress-mitm:primary`, read once when the Sandbox starts) | No command; replacing breaks running Sandboxes, below |

An init Job's pod template is immutable, so "re-run the Job" below means delete it and apply the components again, which re-creates it:

```sh
kubectl -n boxe-system delete job <job> --wait=true
kubectl apply -k deploy/      # or your overlay
```

The Jobs are idempotent: each creates only the Secrets that are missing.

### Sandbox Token signing keys

`boxe-identity keys` edits the pool in Secret `boxe-identity-token-keys`, from a kubeconfig that may update that Secret. boxe-identity itself cannot write it, and picks up every change without a restart. Run it from the repository (`go run ./cmd/boxe-identity keys ...`) or from the `boxe/boxe-identity` image; it takes `--context`, `--kubeconfig` and `--namespace` (default `boxe-system`). The contract is [sandbox-token.md, Signing keys and rotation](contracts/sandbox-token.md#signing-keys-and-rotation).

```sh
go run ./cmd/boxe-identity keys list
go run ./cmd/boxe-identity keys add                          # new key: in the JWKS, not signing
# wait until every relying party has refetched the JWKS: at least 60 s, its max-age
go run ./cmd/boxe-identity keys activate --key-id <new kid>  # signs from now on
kubectl -n boxe-system logs deploy/boxe-identity | grep 'token key pool loaded'
# every replica must log the pool with "active":"<new kid>" before the wait below starts
go run ./cmd/boxe-identity keys retire --key-id <old kid>    # refused until SignedUntil + 60 min + 60 s
```

- `list` shows each key's state and, for a key that no longer signs, when it may be retired.
- Tokens signed by the old key keep verifying until `retire`, which refuses while any of them could be unexpired. The active key cannot be retired.
- **A compromised key:** `add`, `activate` the new key, then `retire --key-id <old> --force`. Every token the old key signed stops verifying at once, so Sandbox-to-Sandbox calls in flight fail until their callers get new tokens (boxe-egress caches a token until 2 minutes before it expires; a refused one is not cached).
- boxe-ingress refetches the JWKS every minute and when a token names an unknown `kid`; `boxe_ingress_token_keys` on its extproc's `:9091/metrics` is the number of keys it holds.
- **Gap:** when the issuer is published at a public URL for AWS (phase 6), the copy must hold the new key before `activate`, and may drop the old key only after `retire`. Nothing automates that copy yet.

### Sandbox CA, token issuer serving CA, component CA

No command rotates these, and no procedure has been tested. The pool format, boxe-identity's and boxe-podcert's Secret watchers and the trust-bundle publishers all handle a pool with several CAs ([sandbox-certificate.md](contracts/sandbox-certificate.md#sandbox-ca-and-trust-bundle) and [sandbox-token.md](contracts/sandbox-token.md#serving-certificate) describe the intended order: publish the new root alongside the old, wait for verifiers to load it, switch issuing, remove the old root after its last certificate expires: 61 minutes for the Sandbox CA, 24 hours for the issuer and component CAs). What is missing is a tool that adds a CA to a pool Secret or switches the active one; editing the pool's JSON by hand is not a supported operation.

Deleting the Secret and re-running the init Job is not a rotation: the new pool holds only the new root, which replaces the old one in the published ClusterTrustBundle, and everything the old root signed stops verifying at once:

- Sandbox CA: every Sandbox's egress fails until boxe-node renews its certificate (at 90% of its hour, so up to about 54 minutes).
- Component CA: mTLS between every pair of components fails until each pod's kubelet fetches a new PodCertificate.

Each CA's root is valid for 5 years by default (`--ca-validity` on the init commands).

### Ingress serving CA

Rotation that keeps the old root trusted while its leaves age out is not automated (`docs/contracts/ingress-gateway.md`, D60). Replacing it is documented and costs Callers a window of failed handshakes:

```sh
kubectl -n boxe-system delete secret boxe-ingress-serving-ca
kubectl -n boxe-system delete job boxe-ingress-init --wait=true
kubectl apply -k deploy/                                 # re-creates the Job: a new root, name-constrained to the ingress domain
kubectl -n boxe-system rollout restart deploy/boxe-ingress   # Envoy drops leaves of the old CA
```

The Job republishes ClusterTrustBundle `boxe.dev:ingress-serving:primary` with the new root only. Callers that project it pick it up when the kubelet refreshes the projection; boxe-egress verifies boxe-ingress against the same bundle, so Sandbox-to-Sandbox calls fail until then too. Callers outside the cluster need the new root distributed by hand. Changing the ingress domain needs the same replacement, since the root is constrained to the domain, and boxe refuses (`ca_unconstrained`) to mint from a CA constrained to another domain unless `--allow-unconstrained-ca` is set.

### People session key

One 32-byte key seals login state, tickets and session cookies. There is no two-key overlap, so rotating it logs every Person out (P4.5):

```sh
kubectl -n boxe-system delete secret boxe-ingress-session-key
kubectl -n boxe-system delete job boxe-ingress-init --wait=true
kubectl apply -k deploy/
kubectl -n boxe-system rollout restart deploy/boxe-ingress
```

The Job leaves the existing serving CA alone. Sessions last 30 minutes by default (`--session-ttl`), so a leaked key's sessions also lapse on their own; the restart makes the old key useless at once.

### Egress MITM CA

No command rotates it, and replacing it breaks running Sandboxes: each Guest reads its trust bundle once, when it starts (architecture section 7), so a Guest started under the old root refuses every leaf minted from a new one.

What the code does: `boxe-certminter` in each boxe-egress pod re-reads the pool from its mounted Secret every 30 seconds (`--ca-reload`) and mints from the active CA, and Job `boxe-egress-init` (`boxe-certminter init`) publishes every root of the pool as `boxe.dev:egress-mitm:primary` ("run as a Job at install and after a hand rotation of the pool"). A non-disruptive rotation would add a new CA to the pool inactive, re-run the Job so new Sandboxes trust both roots, recreate the running Sandboxes, switch the active CA, and later remove the old one. There is no tool for the pool edits, and this has not been tested. If the key leaks, the only path available is to delete the Secret, re-run the Job, and recreate every Sandbox.

## Decision events

Every enforcement decision is exactly one JSON line with `"msg":"boxe.decision"` on the stdout of the component that made it ([decision-event.md](contracts/decision-event.md)). No event ever holds a header value, a query string, a body, a credential, a token or a key; credentials appear as their Secret reference.

| Component (`component`) | Where | Stages |
|---|---|---|
| `egress-gateway` | container `extproc` of each `boxe-egress` pod; `extproc_unavailable` from container `envoy` | `connect` (each tunnel), `connection` (each TLS connection in it), `request` (each HTTP request) |
| `dns-relay` | each `boxe-node` pod | `dns` (each query) |
| `ingress-delivery` | each `boxe-node` pod | `delivery` (each delivery to a Sandbox port) |
| `ingress-gateway` | container `extproc` of each `boxe-ingress` pod; `extproc_unavailable` from container `envoy` | `ingress` (each Caller request) |

Each decision is written by the one replica that made it, so read every replica: `kubectl logs deploy/boxe-egress` picks a single pod and misses decisions. For example, every denied request of a Sandbox in the last hour:

```sh
for p in $(kubectl -n boxe-system get pods -l app.kubernetes.io/name=boxe-egress -o name); do
  kubectl -n boxe-system logs "$p" -c extproc --since=1h
done | grep '"boxe.decision"' | grep '/ns/research/sandbox/agent-1"' | grep '"decision":"deny"'
```

How to read one:

- `decision` is what happened (`allow` or `deny`); `reason` says why, from a closed set listed in the contract's [reason table](contracts/decision-event.md#reasons). The same reason is in the `boxe-deny-reason` response header the Guest gets, except at boxe-ingress, which answers every refusal between authenticating the Caller and admitting it with `not_allowed` on the wire (D66): the precise reason (`caller_not_allowed`, `sandbox_not_found`, ...) is only in the event, joined by `x-request-id`.
- `sandbox` names the Sandbox: SPIFFE ID, namespace, identity name (the claim), Sandbox and pod UIDs.
- `policy` and `rule` name the rule that decided (`rule.index` into `spec.rules`, `rule.host` as written). On `route_not_matched` and `path_not_canonical` the rule is the first one covering the host.
- `mode: Audit` with `would_deny: true` is a request an Audit policy forwarded although no route allowed it; `reason` is what Enforce would have said, and no credential was injected.
- `credential` is on allowed requests of rules with effects: `type` (`replaceHeaders`, `resignAwsSigV4`, `sandboxToken`), for `replaceHeaders` one entry per header under `credential.headers.<header>` (its `credential_uri` and `provider`, or its `sandboxJwt` `audience`, and whether it was `injected`), for `resignAwsSigV4` the `credential_uri`, then `injected`, and on failures `credential.failure` with the provider's or gateway's reason (`NAMESPACE_NOT_GRANTED` for a namespace the grant table does not grant, `SECRET_NOT_ENABLED` for an unlabelled Secret, `PROVIDER_NOT_REGISTERED` for a URI naming no registered provider).
- `tunnel_id` joins one tunnel's `connect`, `connection` and `request` events; `delivery_id` joins an `ingress` allow to the node's `delivery` event.

The common reasons when something does not work:

| Reason | Meaning | Look at |
|---|---|---|
| `no_egress_policy` | No Egress Policy selects the Sandbox | the class's labels (`boxe.dev/class` and its `labels`) and the policies' selectors (`boxectl sandbox get` and `boxectl sandbox classes` warn) |
| `not_covered`, `name_not_covered` | No rule covers the host and port (request), or the name (DNS: NXDOMAIN) | add the host; mind the port and `http` versus `https` |
| `route_not_matched`, `path_not_canonical` | The host is allowed, the method and path are not | the rule's `routes`; `boxectl explain` |
| `policy_rejected` | Only rejected (conflicting) policies cover the host | the policies' `Accepted` condition and its message |
| `policy_unknown` | The gateway cannot determine the policy: everything is denied | the CRD skew guard gauges below, boxe-egress's log |
| `credential_refused` | The provider refused the credential (403): namespace not granted, missing, unlabelled, bad value | `credential.failure`; for `NAMESPACE_NOT_GRANTED`, [the grant table](#granting-a-namespace) |
| `credential_provider_unknown` | The rule's `credentialUri` names a provider the install has not registered (403, no call) | `credential.headers.<h>.provider`; [registering a provider](#registering-a-third-party-credential-provider) |
| `credential_unavailable` | The provider was unavailable or timed out (503) | `boxe-credprovider-k8s`, `boxe_credential_fetches_total` |
| `sigv4_invalid`, `body_too_large` | An AWS request the gateway cannot re-sign, or a body over `--sigv4-body-limit` (1 MiB) | `credential.failure` |
| `ingress_rate_limited` | The Sandbox opened too many new ingress hostnames (D67) | the caller's behaviour |
| `extproc_unavailable` | Envoy could not reach its ext_proc: everything on that pod is denied | the extproc container |

**Event budget.** Each Sandbox may write 100 events per second, burst 1000, per producer process (`-event-rate`, `-event-burst`). Past it, decisions are still made, enforced and counted, and a `"msg":"boxe.decision.suppressed"` summary with counts by stage, decision and reason is written every 10 seconds, so no denial disappears silently. `-event-rate=0` lifts the limit.

## Metrics

All on plain HTTP `/metrics`, labelled only by bounded values (never a host, path or Sandbox name):

| Component | Port | Metrics |
|---|---|---|
| `boxe-egress`, container `extproc` | 9091 | `boxe_decisions_total{component,stage,decision,reason,verdict,mode}`, `boxe_decision_events_suppressed_total`, `boxe_decision_event_summaries_total`, `boxe_decision_event_write_errors_total`, `boxe_egress_connection_records_total{result}`, `boxe_egress_connection_log_lag_bytes`, `boxe_egress_connection_rule_unrecovered_total`, `boxe_credential_fetches_total{result}`, `boxe_credential_fetch_duration_seconds{outcome}`, `boxe_egress_ingress_hosts_total{result}`, `boxe_egress_ingress_limiter_sandboxes` |
| `boxe-node` (the node's address) | 9465 | `boxe_decisions_total` for `dns-relay` and `ingress-delivery`, the event counters, `boxe_ingress_delivery_open_streams`, `boxe_ingress_delivery_handshake_failures_total`, `boxe_node_api_stale` (D98), `boxe_node_policy_narrowings_total` and `boxe_node_tunnel_policy_resets_total{phase}` (D97) |
| `boxe-ingress`, container `extproc` | 9091 | `boxe_decisions_total` for `ingress-gateway`, the event counters, `boxe_ingress_delivery_records_total{result}`, `boxe_ingress_delivery_log_lag_bytes`, `boxe_ingress_token_keys`, `boxe_ingress_token_key_fetch_errors_total` |
| `boxe-ingress`, container `certs` | 9092 | `boxe_ingress_certs_mints_total`, `boxe_ingress_certs_cache_hits_total`, `boxe_ingress_certs_refusals_total{reason}`, `boxe_ingress_certs_live_leaves`, `boxe_ingress_certs_max_leaves` and `boxe_ingress_certs_new_name_rate` (the configured `--max-leaves` and `--new-name-rate`) |
| `boxe-controller` | 9091 | `boxe_egress_policies{state,reason,mode}`, `boxe_egress_policy_crd_schema_outdated`, `boxe_egress_policy_schema_sentinel_invalid`, `boxe_egress_policy_status_writes_total{result}`, `boxe_egress_policy_status_syncs_total{result}`, `boxe_ingress_policies`, `boxe_ingress_policy_schema_sentinel_invalid`, `boxe_ingress_policy_status_writes_total`, `boxe_ingress_policy_status_syncs_total`, `boxe_sandbox_reconciles_total{result}` (the phase written: `Pending`, `Ready`, `Failed`, or `error`) |
| `boxe-identity` | 9091 | `boxe_identity_token_ready{component="key_pool"\|"issuer_ca"}` |
| Envoy, both gateways | 15021 | Envoy's own stats, at `/stats/prometheus` |

### Alerts

boxe ships one set of alert rules, for the Ingress Gateway's minting limits and boxe-node's API freshness: [`deploy/monitoring/prometheus-rules.yaml`](../deploy/monitoring/prometheus-rules.yaml), a Prometheus Operator `PrometheusRule`. It is not part of `kubectl apply -k deploy/` (the CRD exists only where the Operator is installed); apply it yourself, or copy its `spec.groups` into a Prometheus rule file. The rules expect the metrics ports above to be scraped with a `pod` label. Its runbooks are [below](#runbook-ingress-minting-limits) and [after it](#runbook-boxe-node-api-stale), and `deploy/monitoring/rules_test.go` holds every metric and label value in it to the code.

| Alert | Fires when | Severity |
|---|---|---|
| `BoxeIngressNewNamesRateLimited` | a `boxe-ingress` replica refused new hostnames for `rate_limited` in every 5-minute window for 10 minutes | warning |
| `BoxeIngressLeafCapReached` | a replica refused a new hostname for `cap_reached` | critical |
| `BoxeIngressLiveLeavesNearCap` | a replica's `boxe_ingress_certs_live_leaves` is above 80% of `boxe_ingress_certs_max_leaves` for 5 minutes | warning |
| `BoxeEgressSandboxCyclingIngressHostnames` | a `boxe-egress` replica refused a Sandbox's new ingress hostnames (`ingress_rate_limited`, D67) for 5 minutes | warning |
| `BoxeNodeAPIStale` | a `boxe-node` has been stale (`boxe_node_api_stale == 1`, D98) for 1 minute | critical |

**No other alert rules ship.** These are the other conditions the contracts name as worth alerting on, with the metric that shows each:

| Condition | Expression | Why |
|---|---|---|
| CRD skew guard denying all egress | `boxe_egress_policy_crd_schema_outdated == 1` or `boxe_egress_policy_schema_sentinel_invalid == 1` | boxe-egress denies everything and boxe-controller writes no status ([upgrades](#upgrades)) |
| IngressPolicy sentinel missing or pruned | `boxe_ingress_policy_schema_sentinel_invalid == 1` | boxe-controller stops writing IngressPolicy status. boxe-ingress does not check the sentinel yet (P5.7), so this is also the only signal of a stripped IngressPolicy CRD |
| Token side of boxe-identity degraded | `boxe_identity_token_ready == 0` | Sandbox Tokens cannot be minted (no Sandbox-to-Sandbox, no AWS); boxe-identity stays ready on purpose (D33) |
| boxe-ingress holds no token keys | `boxe_ingress_token_keys == 0` | every Sandbox Caller is refused |
| Rejected policies | `boxe_egress_policies{state="rejected"} > 0` | a rejected policy allows nothing and denies its hosts |
| Status cannot be trusted | `rate(boxe_egress_policy_status_syncs_total{result="unready"}[10m]) > 0` | `Accepted` conditions are going stale |
| Gateway caller misconfigured | `boxe_credential_fetches_total{result="CALLER_NOT_EGRESS_GATEWAY"}` increasing | a deployment fault: the provider refuses the gateway |
| Credential Provider failing | `rate(boxe_decisions_total{reason="credential_unavailable"}[5m]) > 0` | credentialed requests get 503 |
| ext_proc down | `rate(boxe_decisions_total{reason="extproc_unavailable"}[5m]) > 0` | that gateway pod denies everything |
| Decision log falling behind | `boxe_egress_connection_log_lag_bytes`, `boxe_ingress_delivery_log_lag_bytes` growing; `boxe_decision_event_write_errors_total` increasing | events are late or lost |
| A sandbox node not enforcing | the node keeps the taint `boxe.dev/not-enforcing` | no metric; `kubectl get nodes -o custom-columns=NAME:.metadata.name,TAINTS:.spec.taints[*].key` |

### Runbook: ingress minting limits

`boxe-ingress` mints a 15-minute serving leaf per exact hostname, on the first TLS handshake that names it, before any Caller is authenticated (D60). Each replica bounds that with two limits on its `certs` container:

- `--new-name-rate` (1 per second) and `--new-name-burst` (64): new names, those holding no live leaf on this replica, spend a token. Past it the name is refused `rate_limited`.
- `--max-leaves` (1024): past it every new name is refused `cap_reached` until a leaf expires.

A renewal, or a hostname that already holds a leaf, spends nothing and is never refused. A refused hostname gets no certificate: the Caller's TLS handshake fails (Envoy resets it), and no request is made. The limits cannot tell a junk name from a live Sandbox's hostname (they never ask whether it exists, D66, D67), so **during a flood a hostname this replica has not certified yet is refused like the junk**, while hostnames already in use are unaffected. Once the flood stops, a new hostname gets a leaf within 1/rate seconds (one second by default); P5.2 measured it on kind (`docs/findings/P5.2.md`).

**`BoxeIngressNewNamesRateLimited`.** Someone is opening TLS to the listener with new server names faster than the rate, without a break for 10 minutes.

1. Find which replicas: the alert's `pod`. Read `boxe_ingress_certs_refusals_total` and `boxe_ingress_certs_mints_total` on each (`kubectl -n boxe-system get --raw /api/v1/namespaces/boxe-system/pods/<pod>:9092/proxy/metrics`). Refusals in the thousands per minute are a flood. A few per minute, with mints at the rate, is a legitimate load above `--new-name-rate`.
2. Is it a Guest? A Guest can reach the listener only through boxe-egress, which limits each Sandbox's new ingress hostnames (D67) before anything reaches boxe-ingress. If `BoxeEgressSandboxCyclingIngressHostnames` fires too, the decision events name the Sandbox: `reason":"ingress_rate_limited"` in every `boxe-egress` pod's `extproc` log (see [Decision events](#decision-events)). Deal with that Sandbox (its policy's wildcard `sandboxToken` rule, or the Sandbox itself).
3. Otherwise the source is outside boxe: whatever can reach the `boxe-ingress` Service or its external address. boxe has no per-source limit for it (phase 6). Block the source where it enters (your load balancer, firewall or NetworkPolicy); the minter has nothing to say about who sent a server name, and its refusals are logged only at debug level, so they cannot flood the log.
4. If it is legitimate, raise the limits (below).

While it fires, Callers of hostnames in use are fine. Tell people whose new Sandbox's hostname fails its TLS handshake to retry once the flood is handled; nothing has to be restarted afterwards.

**`BoxeIngressLeafCapReached`.** With the defaults the rate holds a flood under the cap (64 + 1 × 900 s = 964 names per leaf lifetime, under 1024), so reaching the cap means the rate was raised without the cap, or a legitimate load needs more live hostnames than the cap. New hostnames on that replica fail their handshake until leaves expire, at most 15 minutes. If it is a flood, handle it as above; the cap is the backstop that keeps the minter's and Envoy's memory bounded, so do not lift it to get through a flood. If it is legitimate, raise both limits together (below).

**`BoxeIngressLiveLeavesNearCap`.** Over 80% of the cap is in use for 5 minutes, before any refusal. Check `boxe_ingress_certs_mints_total` for a step (a flood that the rate is holding, which will stop short of the cap with the defaults) against a steady climb (real growth: plan the raise below).

**`BoxeEgressSandboxCyclingIngressHostnames`.** One Sandbox opened more than 16 new ingress hostnames, then more than one per 10 s, through one egress replica (D67): it gets `429 ingress_rate_limited` and nothing reaches boxe-ingress. The events name it. An agent talking to a handful of peers never meets this; a Guest enumerating hostnames does.

#### Raising `--new-name-rate` and `--max-leaves` together

Raise them as a pair, on the `certs` container's arguments in `deploy/boxe/boxe-ingress.yaml` (or your overlay), then `kubectl -n boxe-system rollout restart deploy/boxe-ingress`. Restarting drops every replica's leaves, so each hostname is minted again on its first handshake, which spends the new burst.

1. **Size the cap from the rate.** Keep `--new-name-burst + --new-name-rate × 900 < --max-leaves` (900 s is the leaf lifetime). Then the rate holds any flood below the cap, and the cap only ever stops a load the rate let through, as with the defaults. For example `--new-name-rate=4` needs `--max-leaves` above 64 + 3600 = 3664, say 4096.
2. **Raise the memory limit with the cap.** Every live leaf holds an SDS stream in `certs` and a leaf in Envoy. The unbounded minter was OOM-killed at 128Mi after about 2600 names (P4.4b), about 50 KiB a name; budget at least 64 MiB plus 100 KiB per leaf for `certs` (256Mi covers the default 1024 with room); for 4096, about 512Mi. Envoy's memory per leaf has not been measured: watch the `envoy` container's use after the raise and keep its limit (512Mi) well above it.
3. **The limits are per replica.** A Service spreads connections, so a hostname in use is usually minted on every replica; more replicas add room for Callers, not for distinct names. Size each replica for every hostname in use.
4. **Keep the egress limit.** `--ingress-new-host-rate` and `--ingress-new-host-burst` on boxe-egress (D67) bound what each Sandbox can spend; they do not need raising with these, unless one Sandbox legitimately opens more than 106 new peers in 15 minutes.
5. **Check afterwards** that `boxe_ingress_certs_max_leaves` and `boxe_ingress_certs_new_name_rate` show the new values on every replica, and that the `certs` container stays well under its memory limit (`kubectl top pod`) with `boxe_ingress_certs_live_leaves` at its usual level.

### Runbook: boxe-node API stale

`boxe-node` judges its own view of the API from positive proof (D98): each of its three watches (pods on its node, Sandboxes, EgressPolicies) must be established, and a GET of its own Node object, every 10 s with a 5 s timeout, must succeed. When a watch has not been established for 30 s, or no heartbeat has succeeded for 30 s, it is **stale**: `boxe_node_api_stale` is 1, its log says `boxe-node's view of the API is stale` with the reason, and until it is fresh again:

- its DNS relay answers SERVFAIL for every name, for every Sandbox on the node (decision events with reason `policy_unknown`);
- ingress delivery refuses every new stream to that node's Sandboxes;
- the rule set is untouched and the Tunnel keeps carrying old and new connections, because the Egress Gateway decides each one.

It is fresh again once every watch is re-established and a heartbeat has succeeded since it went stale; the log says `fresh again`. On recovery it compares each Sandbox's policy with the one it last knew and resets the tunnels of any whose policy narrowed meanwhile (D97).

**`BoxeNodeAPIStale`.** The node cannot reach the API, or the API does not answer it.

1. Find the node: the alert's `pod` is that node's `boxe-node`. Read its log for the reason (`no successful heartbeat`, or `no established <name> watch`) and for `API heartbeat failed` errors.
2. If every `boxe-node` is stale, the API server is down or unreachable from the sandbox nodes: fix that; Sandboxes get no DNS until it returns.
3. If one node is stale, check that node's path to the `kubernetes` Service (`kubectl get --raw /readyz` from a pod on it, the CNI and kube-proxy there) and that `boxe-node` may still GET its own Node (its ClusterRole).
4. If the heartbeat succeeds but a watch is not established, an informer cannot list or watch (RBAC, or an EgressPolicy CRD it cannot read): the log names it.

Nothing has to be restarted afterwards: DNS and delivery come back within a few seconds of the API answering.

## Upgrades

An upgrade applies the same three steps as the install, from the new tree: `kubectl apply -f deploy/boxe/namespace.yaml` (a no-op unless the settings changed, and they cannot change in place), the CRDs, then `kubectl apply -k deploy/`.

**Apply the new CRDs first, server-side, and wait until they are Established, before the new components:**

```sh
kubectl apply --server-side -f deploy/crd/
kubectl wait --for=condition=Established crd --all --timeout=60s
kubectl apply -k deploy/
```

This order matters because of the CRD skew guard (architecture section 5, decisions D25 and D80):

- **The schema-revision rule.** Some EgressPolicy fields allow more when absent: `routes`, `paths`, `effects`, the selector's `matchLabels`. An API server holding an older CRD silently prunes fields it does not know, so a policy written with `routes` would be stored, and enforced, as one that allows every request. So a field like that is never added to a released API version, and until v1alpha1 is released the EgressPolicy CRD carries the annotation `boxe.samueltorres.github.io/schema-revision` (7 today; `boxectl version` prints the revision it was built against). boxe-extproc reads the CRD and, while its revision is missing, unreadable or lower than its own, decides no policy and denies all egress.
- **The schema sentinel.** `boxe-system/boxe-schema-sentinel` (an EgressPolicy and an IngressPolicy) sets every such field. boxe-egress trusts an EgressPolicy LIST only if the sentinel in that same response is intact, and relists on every CRD change, so a LIST decoded under an old schema is never trusted. A missing sentinel denies all egress until it is re-applied; it does not heal itself. The kustomization applies the sentinels first; never delete them.

So new components on an old CRD deny all egress until the CRD is updated (fail closed), which is why the CRDs go first. During the upgrade, watch `boxe_egress_policy_crd_schema_outdated` and `boxe_egress_policy_schema_sentinel_invalid` on boxe-controller return to 0.

**Never apply an older CRD**, not to roll back, not from an older checkout, not from another branch:

- From revision 7 the EgressPolicy and IngressPolicy schemas are non-pruning (D82): a CRD of revision 7 or later keeps fields it does not know. A CRD older than revision 7 prunes, on every write, the fields it does not know. boxe-controller does not write status then (D81), but any other write to a policy during that window, a `kubectl apply` or `edit`, another controller, stores it pruned, permanently. Re-applying the newer CRD later does not bring the fields back; the policy has to be re-applied from its source. The ValidatingAdmissionPolicy `boxe-crd-revision` (`deploy/boxe/boxe-crd-guard.yaml`) therefore refuses lowering the EgressPolicy CRD's schema revision; do not remove it to get an older CRD in.
- The IngressPolicy CRD has no schema revision, so that guard does not cover it. boxe-ingress decides only from a LIST whose IngressPolicy sentinel is intact (P5.7), so an older or stripped IngressPolicy CRD refuses every request rather than admitting more, but third parties' writes in that window still store IngressPolicies pruned.
- Because the schemas keep unknown fields, `kubectl apply` no longer refuses a misspelled field. boxe rejects such a policy as Invalid (its `Accepted` condition names the field, and it keeps denying its hosts); boxe-node's DNS relay answers none of its hosts, and the console and `boxectl sandbox get` show it Invalid (Q218). Run `boxectl lint` before applying.
- `make gate` force-applies this tree's CRDs (`--force-conflicts`) on the shared test cluster; that is for the test cluster only.

**To roll back, roll back the components and keep the newer CRDs.** An older boxe-extproc accepts a CRD whose revision is higher than its own, and checks only the sentinel fields it knows (the sentinel's rules are append-only). A policy that uses a field the older gateway does not know is rejected as Invalid and keeps denying its hosts.

Other things to know when upgrading:

- **Init Jobs.** A changed Job template cannot be applied over the old Job: delete the four init Jobs first (`kubectl -n boxe-system delete job boxe-podcert-init boxe-identity-init boxe-egress-init boxe-ingress-init`). They never overwrite an existing CA or key, so re-running them is safe.
- **Restarts.** Most configuration is read at start. After applying, `kubectl -n boxe-system rollout restart` the Deployments and DaemonSet whose images or configuration changed, and wait for `rollout status`. boxe-egress keeps open tunnels across a policy change, not across a restart.
- **The install settings** cannot change in an upgrade: the ConfigMap is immutable. Changing one means deleting and recreating `boxe-install`, restarting every component, and for the trust domain new CAs ([install guide](install.md#1-the-namespace-and-the-install-settings)). That has not been exercised. While it is missing, the `boxe-sandbox-pod` admission policy refuses every pod in the cluster outside `kube-system` and `boxe-system` (it reads the ConfigMap as its parameter and fails closed; Q212): replace it in one step, `kubectl create --dry-run=client -f deploy/boxe/namespace.yaml -l app.kubernetes.io/part-of=boxe -o yaml | kubectl replace --force -f -` (the selector picks the ConfigMap out of the file, so the namespace is not replaced). An upgrade from before P5.10 must add `sandboxRuntimeClasses` this way before the new boxe-node and boxe-identity can start. The kubelet keeps an immutable ConfigMap cached while any pod on its node references it, so a rolled pod can start with the old copy and fail with `couldn't find key sandboxRuntimeClasses`: restart the kubelets, which drops the cache and leaves running pods alone (`make deploy` and `make gate` do it on kind). Deleting the pods is not enough: their controllers replace them before the old ones are gone, so the cache is never dropped (found again by P5.9). An upgrade from before P5.9 must add `credentialProviders` the same way, and one from before P8.4 `sandboxInitImage` (boxe-controller does not start without it; `make deploy` and `make gate` replace the ConfigMap when the keys differ).
- **Credentials since P5.9 (ADR 0006).** The API changed in place (schema revision 6, D95): every policy's `credential` must be rewritten as `effects` with credential URIs ([policy cookbook](policy-cookbook.md)). An install upgraded from an earlier build also needs a [grant](#granting-a-namespace) for each namespace that used credentials: the old rule (a Sandbox reads its own namespace's labelled Secrets) is gone, and until the grant exists those requests are refused with 403 `credential_refused`, `NAMESPACE_NOT_GRANTED`. `boxe-install` gains the key `credentialProviders`, which `boxe-egress` requires: replace the ConfigMap as above (`make deploy` and `make gate` do it when the keys differ). `boxe-credprovider-aws` lost its ClusterRole (static AWS keys moved to `boxe-credprovider-k8s`, D93); `kubectl apply` does not delete it, so delete `clusterrole,clusterrolebinding boxe-credprovider-aws` (`make deploy` and `make gate` do).
- **SandboxClasses since P8.4 (D119).** The boxe Sandbox's spec changed in place: `spec.template` is gone, and `spec.className` is required. boxe-controller cannot render a Sandbox stored before P8.4 (it names no class), so delete those Sandboxes and create them again from a class; their claims go with them. Before that, write the classes, grant `use` on them ([Sandbox classes](#sandbox-classes)), and apply `deploy/` (it now includes `deploy/boxe/boxe-sandbox-class.yaml`). boxe-controller gains create and delete on SandboxTemplates and SandboxWarmPools, read on SandboxClasses and patch on their status, and boxe-node gains get on RuntimeClasses, all in the manifests. Users no longer need to read templates or pools.
- **agent-sandbox upgrades** must keep propagating a claim's creator stamp to the Sandbox's pod (D3), and copying a template's labels, `boxe.dev/class` included, onto the pod; `TestCreatorStamp`'s propagation check is the test to re-run.
- **Running Sandboxes** keep the trust bundle and certificates they have; Sandboxes do not need recreating for a boxe upgrade unless the MITM root changed.

## Sandbox classes

Every Sandbox is made from a SandboxClass (`sandboxclasses.boxe.samueltorres.github.io`, shortName `boxclass`): a cluster-scoped, typed description of one kind of microVM that only platform admins write (D112, [Q188](decisions/Q188-sandbox-api-ruling.md)). A Sandbox names its class in `spec.className` and may choose, inside the class's bounds, an image, a command, arguments, added environment variables and a size. It also declares its own TCP ports (Q216). Everything else comes from the class: the RuntimeClass, the labels and so the policies, the security level and the user it runs as, and the placement. boxe-controller renders the class and the Sandbox's choices into the pod (`internal/sandboxrender`); no class field reaches a rule that protects the node.

The install ships no class, so no Sandbox can be made until you write one. The examples are in [`examples/classes/`](../examples/classes/): `agent.yaml` (a small agent at level `NonRoot`), `docker.yaml` (Docker in the Guest at level `Privileged`), `locked.yaml` (`python-locked`, locked down on purpose), `uid.yaml` (`agent-uid`, NonRoot as UID 10001), `grants.yaml`, `sandboxes.yaml` and `agent-egress-policy.yaml`.

### Writing a class

```yaml
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: SandboxClass
metadata: {name: agent}              # a DNS label of at most 63 characters: it becomes a label value
spec:
  runtimeClassName: kata-qemu        # required; one of boxe-install's sandboxRuntimeClasses
  image:
    default: localhost:5001/boxe/sandbox-base:dev  # required; always allowed (here the kind test build)
    allowed: ["*"]                   # optional; absent: the default only
  resources:
    default: {cpu: "1", memory: 1Gi} # required; requests equal limits, and Kata sizes the VM from them
    max: {cpu: "4", memory: 8Gi}     # optional; absent: a Sandbox may ask for the default or less
  env: [{name: BOXE_DOCKER, value: "off"}]
  labels: {boxe.dev/profile: coding-agent}
```

Every field is shaped so that leaving it out allows less (ADR 0008):

| Field | What it does | When absent |
|---|---|---|
| `runtimeClassName` | The RuntimeClass of every Sandbox of the class. It must be in `sandboxRuntimeClasses`, or the class is not accepted | Required |
| `image.default`, `image.allowed` | The default image, and the others a Sandbox may name: exactly `["*"]` for any image, otherwise each entry an exact repository (no tag or digest: any tag or digest of it) or a prefix ending in `/`. Compared as literal strings: `python` does not allow `docker.io/library/python`, and `ghcr.io/acme` would not end in `/`, so it allows only that repository | Only the default runs |
| `resources.default`, `resources.max` | The size of every Sandbox, and the most one may ask for. Each `max` value must be at least the default | The maximum is the default |
| `labels` | Up to 8 pod labels for policies to select, each key under `boxe.dev/`. `boxe.dev/class` and `boxe.dev/sandbox` are refused: boxe sets them | Only `boxe.dev/class` and `boxe.dev/sandbox` |
| `env` | Literal variables set in container `main`. A Sandbox cannot override one (D115), and none may be a trust variable boxe sets (`SSL_CERT_FILE`, `CURL_CA_BUNDLE` and the rest) | Nothing added |
| `disk` | One emptyDir of `size` at `mountPath`, not under `/etc/boxe`, `/proc`, `/sys` or `/dev` | No volume |
| `security` | The level, below. At `NonRoot`, `runAsUser` and `runAsGroup` choose the UID and GID (Q215): never 0, refused at the other levels, and no capability comes with them; the GID is also the pod's `fsGroup` | Level `NonRoot`, UID and GID 1000 |
| `readyCommand` | Container `main`'s exec readiness probe (every 5 s, up to 60 failures) | No probe |
| `placement.nodeSelector`, `placement.tolerations` | Narrow where the Sandboxes run, on top of boxe's own `boxe.dev/sandbox-node: "true"` selector and toleration. The selector may not set `boxe.dev/sandbox-node`; each toleration must name a key (no wildcard) and none may be `boxe.dev/not-enforcing` | boxe's own only |

Ports are not a class field: each Sandbox declares its own (`spec.ports`, `boxectl sandbox create --port`, Q216), and an IngressPolicy decides who reaches them. A namespace-wide IngressPolicy opens its ports on every Sandbox in the namespace that declared them.

There is no pod template, no annotation, no volume other than `disk`, no `imagePullSecrets` and no GPU. Image pulls use the nodes' credentials, also under `allowed: ["*"]` (provisional, open point 9).

boxe fixes the rest of the pod whatever the class says: no service account token, no host namespaces or `hostPath`, exec-only probes, no pod annotations (so no `io.katacontainers.*` setting), no service links, one container `main`, `networkPolicyManagement: Unmanaged`, and the init container `trust`. That container runs the install's `sandboxInitImage` as UID 1000 and joins the two ClusterTrustBundles into `/etc/boxe/trust/ca-bundle.pem`, which every trust variable in `main` names. The `boxe-sandbox-pod` admission policy checks the rendered pod again, independently ([contract](contracts/sandbox-pod-admission.md)).

boxe-controller reports on each class in its `Accepted` condition: `True` (reason `Accepted`) when it would make Sandboxes of it, `False` (reason `Invalid`) with every problem in the message otherwise, such as a RuntimeClass not in `sandboxRuntimeClasses`:

```sh
kubectl get sandboxclasses.boxe.samueltorres.github.io
kubectl get sandboxclasses.boxe.samueltorres.github.io agent -o jsonpath='{.status.conditions[?(@.type=="Accepted")].message}{"\n"}'
```

The condition only reports: boxe-controller checks the class again each time it renders a Sandbox, and refuses one that does not pass (`ClassNotAccepted`).

### Granting use

A cluster-scoped class would otherwise be open to every namespace. Creating a Sandbox of class `x` in namespace `n` needs the verb `use` on `sandboxclasses`, resource name `x`, in `n` (D113). The admission policy `boxe-sandbox-class-use` asks the API server's authorizer at create, as the requesting user with their live groups, and refuses the Sandbox otherwise. No grant, no Sandbox; nobody is exempt, and `system:masters` passes only because RBAC allows it everything. Keeping the grant is provisional (open point 2).

A Role and RoleBinding in the Team's namespace grant it (`examples/classes/grants.yaml`):

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: sandbox-classes, namespace: agents}
rules:
- apiGroups: [boxe.samueltorres.github.io]
  resources: [sandboxclasses]
  resourceNames: [agent, docker]
  verbs: [use]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: sandbox-classes, namespace: agents}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: sandbox-classes}
subjects: [{apiGroup: rbac.authorization.k8s.io, kind: Group, name: team-agents}]
```

A ClusterRoleBinding to a ClusterRole with such a rule grants the classes in every namespace; a rule with no `resourceNames` grants every class. `use` is separate from creating Sandboxes (`create` on `sandboxes.boxe.samueltorres.github.io`), which the Team's own Role grants (`examples/getting-started/team.yaml`). Users need no rights on SandboxTemplates, SandboxWarmPools or SandboxClaims.

Every authenticated user may read every class (ClusterRole `boxe-sandboxclass-reader`, bound to `system:authenticated`): a class holds no secret, and reading one grants nothing. `boxectl sandbox classes -n <namespace>` lists the classes the user may use there, with what each gives and the policies that would select its Sandboxes.

### Security levels

`security.level` decides what agent code may do to its own Guest, never to the node (D123). The admin chooses it; a Sandbox cannot set or change it.

| Level | For | Container `main` |
|---|---|---|
| `NonRoot` (also when `security` is absent) | A small agent with nothing extra | UID and GID 1000 (pod `fsGroup` 1000), `runAsNonRoot`, `allowPrivilegeEscalation: false`, every capability dropped, seccomp `RuntimeDefault` |
| `Root` | Agents that install packages or need a few capabilities | UID 0, the runtime's default capabilities plus `security.addCapabilities`, seccomp `RuntimeDefault`, not privileged |
| `Privileged` | Docker and other nested containers | `privileged: true`, UID 0, seccomp `Unconfined`: every capability and the Guest's own devices |

- **`addCapabilities` only adds,** and only at `Root`: names without `CAP_`, `ALL` refused. There is no drop list; a class that wants fewer capabilities uses `NonRoot` (provisional, open point 5).
- **`NonRoot` is UID 1000, fixed** (provisional, open point 6). An image whose `USER` is root still starts, as UID 1000. The base image's `boxe-guest-init` then skips the system trust store, the Docker disk and dockerd; the trust variables still point every tool at the bundle.
- **Docker** needs `Privileged`, `disk` (boxe-guest-init loop-mounts an ext4 image from it at `/var/lib/docker`, because overlayfs cannot sit on virtio-fs), about 2Gi of memory, and an image built on `images/sandbox-base` (`examples/classes/docker.yaml`). Docker at `Root` with added capabilities is untested.

### The Privileged level and `privileged_without_host_devices`

Under Kata, a privileged container is root over the Guest only while the CRI runtime's handler sets `privileged_without_host_devices = true`; without it the runtime hands the node's devices to the VM. kata-deploy sets it (docs/findings/P0.2.md). boxe-node checks it before it registers any privileged Sandbox pod, whether a class rendered it or a hand-written template did (provisional, open point 4):

- It reads the pod's RuntimeClass for its handler, then asks the CRI runtime for its verbose Status. containerd reports its effective configuration there, drop-in files merged, and boxe-node reads `containerd.runtimes.<handler>.privileged_without_host_devices`.
- **Fail closed.** A runtime that does not report the key (CRI-O, an older containerd), a missing handler, an error, or `false` leave the pod unregistered: the standing drop applies, and it gets no Tunnel and no certificate, as a runc pod would. The Sandbox stays `Pending`.
- The answer is cached for one minute per RuntimeClass, so a fixed runtime configuration is seen within a minute.

Each refusal is logged once per pod, at error level, with reason `privileged_host_devices` and the cause in `err`:

```sh
for p in $(kubectl -n boxe-system get pods -l app.kubernetes.io/name=boxe-node -o name); do
  kubectl -n boxe-system logs "$p"
done | grep privileged_host_devices
```

To check a node's setting by hand, run `crictl info` on it and read `config.containerd.runtimes.<handler>.privileged_without_host_devices`; the handler is `kubectl get runtimeclass <name> -o jsonpath='{.handler}'`.

### The `boxe.dev/class` label

boxe-controller sets `boxe.dev/class: <class name>` on every pod it renders, beside the class's `labels`, so a policy can select a class's Sandboxes with no label an admin wrote ([policy cookbook](policy-cookbook.md)). `labels` remains for grouping several classes under one policy.

The admission policy `boxe-class-label` (D117) keeps the label honest: only boxe-controller may set it on a SandboxTemplate, and only agent-sandbox's controller (`system:serviceaccount:agent-sandbox-system:agent-sandbox-controller`) on an agent-sandbox Sandbox or a pod, where it copies the template's labels. Anyone else adding or changing it is refused; an update that leaves it as it was is not checked. If you install agent-sandbox under another namespace or service account, change the policy to match, or agent-sandbox cannot create class-made pods.

### What a Sandbox is made of, and when the class changes

For each Sandbox, boxe-controller creates, in the Sandbox's namespace and owned by it, a SandboxTemplate and a SandboxWarmPool both named `boxe-<Sandbox UID>`, then a SandboxClaim of the Sandbox's own name that names the pool (D120). The pool has no replicas: agent-sandbox creates the Sandbox's pod cold, in a few seconds with the image cached. Deleting the Sandbox deletes all three. boxe never adopts a template, pool or claim it did not create for this Sandbox's UID.

The class is read once, when the backend objects are first rendered (D116), and the Sandbox's `status.class` records its name, UID and generation. A later change to the class, or its deletion, does not touch a running Sandbox; an admin who wants Sandboxes to follow a tightened class deletes them. If someone deletes a Sandbox's template, it is rendered again from the class as it then is, and the Sandbox fails if it no longer fits.

### Troubleshooting a Sandbox

A user without the `use` grant gets nothing to troubleshoot: `boxe-sandbox-class-use` refuses the create (`you may not use SandboxClass <x> in namespace <n>`), and no Sandbox is stored. A stored Sandbox that gets no backend objects, or whose claim is not its own, is phase `Failed` with condition `Claimed` `False`, and the reason says why. `boxectl sandbox create` checks the class's bounds before it writes the Sandbox, and stops with the reason when boxe-controller reports one, so a user of boxectl rarely meets these in a status. To read it:

```sh
kubectl -n <namespace> get sandboxes.boxe.samueltorres.github.io <name> -o jsonpath='{.status.conditions[?(@.type=="Claimed")].reason}: {.status.conditions[?(@.type=="Claimed")].message}{"\n"}'
```

| Reason | Meaning | What to do |
|---|---|---|
| `ClassNotFound` | No class of that name | Fix `className`, or write the class |
| `ClassNotAccepted` | The class fails boxe-controller's checks, such as a RuntimeClass not in `sandboxRuntimeClasses`, or the install's `sandboxInitImage` is invalid | The class's `Accepted` message |
| `ImageNotAllowed` | The image is neither the default nor allowed by `image.allowed` | Another image, or widen the class |
| `ResourcesNotAllowed` | A size above the class's `max` (or its default, when it sets no max), or not above zero | A smaller size, or raise `max` |
| `EnvNotAllowed` | The Sandbox sets a variable the class or boxe sets; env only adds names (provisional, open point 8) | Drop the variable, or change the class |
| `BackendNotOwned` | A SandboxTemplate or SandboxWarmPool named `boxe-<Sandbox UID>` exists and is not this Sandbox's | Delete it, or the Sandbox |
| `BackendRefused` | The API server refused the template or pool (admission, RBAC, agent-sandbox's CRDs missing); the message is its answer | boxe-controller's RBAC, `boxe-class-label`, agent-sandbox's install |
| `ClaimNotOwned` | A SandboxClaim of the same name exists and is not this Sandbox's | Delete one of them, or use another name |
| `CreatorMismatch` | The claim this Sandbox controls does not carry its creator stamp in both places | Delete the Sandbox and create it again; check the creator-stamp policies |
| `ClaimRefused` | The API server refused the claim; the message is its answer | `boxe-creator-claim`, boxe-controller's RBAC |
| `NoCreator` | The Sandbox has no `boxe.dev/creator` stamp | Were the creator-stamp policies installed when it was created? |
| `SandboxUnreadable` | boxe-controller cannot read the Sandbox | boxe-controller's RBAC and log |

A Sandbox that stays `Pending` with `Claimed` `True` was rendered and claimed: look at the pod (`boxectl sandbox get`), at admission (`boxe-sandbox-pod` refusals show on the agent-sandbox Sandbox), and, for a `Privileged` class, at boxe-node's `privileged_host_devices` log above.

### Warm starts and the escape hatch

Class-made Sandboxes start cold. Warm pools return with a namespaced `SandboxPool` kind (D121, not built); until then cold start is provisional (open point 1).

An admin who needs warm starts, or a pod no class can describe, keeps the escape hatch outside boxe's API: a hand-written agent-sandbox SandboxTemplate, a SandboxWarmPool, and SandboxClaims written directly ([`examples/sandbox-base/sandbox-template.yaml`](../examples/sandbox-base/sandbox-template.yaml)). Such pods are still policed by `boxe-sandbox-pod` and by boxe-node's checks, including the privileged one, and `boxectl sandbox get`, `list`, `shell` and `exec` still read direct claims. Whoever writes that template chooses its labels, and so its policies, so give Teams no write access to SandboxTemplates; claim create is opt-in.

## Granting a namespace

The Kubernetes Credential Provider (`k8s.boxe.dev`) serves a Secret to a Sandbox only if its grant table lets the Sandbox's namespace read the Secret's namespace (D91), and only if the Secret carries the label `boxe.dev/credential: "true"` (D11). The table is ConfigMap `boxe-system/boxe-credprovider-k8s-grants`: one data key per Sandbox namespace, whose value is a YAML list of the namespaces it may read.

```yaml
apiVersion: v1
kind: ConfigMap
metadata: {name: boxe-credprovider-k8s-grants, namespace: boxe-system}
data:
  research: |
    - research
    - shared-keys
  billing: "[billing]"
```

- **Default deny.** Nothing is granted unless listed, not even a Sandbox's own namespace. The install does not create the ConfigMap; while it is absent, nothing is granted. Because the install does not ship it, re-applying `deploy/boxe` never resets your grants.
- **Grant, change, revoke** one namespace at a time with a merge patch on its key, which leaves every other key alone:

  ```sh
  kubectl -n boxe-system create configmap boxe-credprovider-k8s-grants 2>/dev/null || true
  kubectl -n boxe-system patch configmap boxe-credprovider-k8s-grants --type merge -p '{"data":{"research":"[research, shared-keys]"}}'
  kubectl -n boxe-system patch configmap boxe-credprovider-k8s-grants --type merge -p '{"data":{"research":null}}'   # revoke
  ```

- **Live.** The provider watches the ConfigMap and applies each change from the next request, without a restart. Each load is logged: `kubectl -n boxe-system logs deploy/boxe-credprovider-k8s | grep 'grant table loaded'` shows the `resource_version` and the grants. Deleting the ConfigMap revokes everything.
- **Malformed entries grant nothing.** A key that is not a namespace name, or a value that is not a YAML list of namespace names, grants nothing and is logged at error level (`grant table entry refused`); the other entries stay in force.
- **A grant is per namespace.** It makes every labelled Secret of the granted namespace available to every policy of the grantee. Put organisation-wide keys in a namespace of their own and grant that.
- **Who can edit.** Only cluster admins: nothing in the install lets anyone else write ConfigMaps in `boxe-system`, and the provider may only read this one. Give Teams no write access to `boxe-system`.
- A request refused for want of a grant is `403 credential_refused` with `credential.failure` `NAMESPACE_NOT_GRANTED`, before any Secret is read. Static AWS keys (`resignAwsSigV4` with a `k8s.boxe.dev` URI) follow the same table; AWS roles (`aws.boxe.dev`) do not, their trust policy decides.

## Registering a third-party Credential Provider

A Credential Provider for another store (Vault, a cloud secret manager) plugs in with no gateway or API change (D90, D96).

1. **Implement** `boxe.credprovider.v1.CredentialProviderService` ([`credprovider.proto`](../api/proto/boxe/credprovider/v1/credprovider.proto), [contract](contracts/credential-provider.md)): `FetchSecret` for `replaceHeaders` URIs, `FetchAWSCredentials` for `resignAwsSigV4` URIs, or both; refuse the other with `INVALID_ARGUMENT` / `REFERENCE_UNSUPPORTED`. Your URIs are `boxe-secret://<your name>/<your path>`; you interpret the path. Answer only the caller `spiffe://<trust-domain>/ns/boxe-system/sa/boxe-egress` (`UNAUTHENTICATED` / `CALLER_NOT_EGRESS_GATEWAY` otherwise), check before reading anything that the Sandbox in `sandbox_spiffe_id` may have the credential (default deny), serve 1 to 16384 bytes of printable ASCII and never trim, and put exactly one `ErrorInfo` (domain `credprovider.boxe.dev`, a `FailureReason` name, metadata `{uri}`) on every refusal; the gateway answers 403 or 503 by its code. A Substrate provider ports by renaming its package, `ate-secret` to `boxe-secret` and `actor_spiffe_id` to `sandbox_spiffe_id`.
2. **Run it in `boxe-system`** under its own service account, with a component certificate: a projected `podCertificate` volume with `signerName: boxe.dev/component-identity`, and the `clusterTrustBundle` of the same signer to verify the gateway, as `deploy/boxe/boxe-credprovider-k8s.yaml` does. Serve gRPC over TLS 1.3, requiring a client certificate. Add a NetworkPolicy that admits its gRPC port only from pods labelled `boxe.dev/credential-client: "true"` (which only boxe-egress carries, D55), as the bundled providers' do.
3. **Register it** in `boxe-install`'s `credentialProviders`:

   ```yaml
   - name: vault.example.com
     address: vault-provider.boxe-system.svc:9443
     spiffeId: spiffe://boxe.local/ns/boxe-system/sa/vault-provider
     rpcs: [FetchSecret]
   ```

   The SPIFFE ID must be a component of `boxe-system` in the install's trust domain (DECISION(P5.9)). `boxe-install` is immutable: edit `deploy/boxe/namespace.yaml`, then replace the ConfigMap as in [upgrades](#upgrades) (`make deploy` does it when it differs, and restarts the kind kubelets) and apply the components again. boxe-egress reads the registry at start and refuses to start with an invalid one. A rolling restart is not enough: the kubelet keeps the old immutable copy cached while any old pod on the node lives (see [upgrades](#upgrades)).
4. **Use it.** Policies name `boxe-secret://vault.example.com/...`. Until it is registered, such requests get `403 credential_provider_unknown`; while it is registered but unreachable, `503 credential_unavailable`. `boxectl lint` notes every URI of a provider other than the bundled ones (BX308), since it cannot see the registry.

## Required DNS for the ingress domain

The cluster's DNS must answer for the ingress domain, for Guests calling other Sandboxes, and your organisation's DNS needs a wildcard record for People and Services outside the cluster. The [install guide](install.md#dns-for-the-ingress-domain) has both, with the CoreDNS block the end-to-end suite uses.

## Known limitations operators meet

- **Piped stdin into a Kata exec loses output.** With non-TTY stdin, an exec into a Kata pod loses all output after the first command once stdin ends; `kubectl exec -i` and `boxectl sandbox exec -i` behave the same, interactive TTY shells (`boxectl sandbox shell`) do not (docs/findings/P5.5.md). Pass scripts as arguments (`exec <name> -- sh -c '...'`) instead of piping them.
- **Cross-Sandbox request forgery.** The ingress domain is one browser site, so a page served by one Sandbox can make a browser send a request with another Sandbox's session cookie to it (`SameSite=Lax` limits it to top-level navigations). Until the domain is on the public suffix list (phase 6), it is a residual risk (architecture section 11).
- **boxe-node is privileged and trusted with every Sandbox on its node**, and holds their certificates (one hour) in memory. Deleting it leaves its nftables rules enforcing; `nft delete table inet boxe` on the node removes them.
- **Class authors are trusted** to choose policies: a class's labels decide which policies select its Sandboxes, so only platform admins write classes. A Sandbox's creator chooses only a class the `use` grant allows, and within it an image, command, env and size, and the ports it declares (Q216): nothing that selects a policy, but its own ports decide where an IngressPolicy that selects it can deliver. Whoever can write a SandboxTemplate or an agent-sandbox Sandbox in a namespace (the escape hatch) can still choose labels other than `boxe.dev/class` and `boxe.dev/sandbox`, and so any policy in it: keep that to admins. Neither decides the VM, the service account token or the probes: the `boxe-sandbox-pod` admission policy refuses a Sandbox pod off `sandboxRuntimeClasses`, with a token, with a non-exec probe or hook, in a host namespace or with a hostPath ([contract](contracts/sandbox-pod-admission.md), P5.10).
