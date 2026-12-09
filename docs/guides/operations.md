---
title: Operations
weight: 5
description: Read decision events and metrics, act on boxe's alerts, rotate keys, upgrade safely past the CRD skew guard, and troubleshoot a denied request.
---

# Operations

For whoever runs a boxe install. Commands assume `kubectl` points at the cluster and run from a checkout of the repository. boxe's components run in namespace `boxe-system`.

## Troubleshoot a denied request

Most questions start with "why was this denied?". Answer it in three steps.

**1. Find the decision event.** Every decision is one JSON line with `"msg":"boxe.decision"` on the stdout of the replica that made it. Read every replica; `kubectl logs deploy/...` picks one pod and misses decisions. The denied requests of Sandbox `agent-1` in namespace `research` in the last hour:

```shell
for p in $(kubectl -n boxe-system get pods -l app.kubernetes.io/name=boxe-egress -o name); do
  kubectl -n boxe-system logs "$p" -c extproc --since=1h
done | grep '"boxe.decision"' | grep '/ns/research/sandbox/agent-1"' | grep '"decision":"deny"'
```

The Guest sees the same reason in the `boxe-deny-reason` response header:

```shell
boxectl sandbox exec agent-1 -n research -- \
  curl -s -o /dev/null -w '%{http_code} %header{boxe-deny-reason}\n' https://api.example.com/
```

A name that does not resolve was denied by the DNS relay; its events are in the `boxe-node` pods' logs, with `"stage":"dns"`.

**2. Read the reason.**

| Reason | Meaning | Fix |
|---|---|---|
| `no_egress_policy` | No `EgressPolicy` selects the Sandbox | Compare the Sandbox's labels (`boxectl sandbox get`) with the policies' selectors |
| `not_covered`, `name_not_covered` | No rule covers the host and port (`name_not_covered`: the name, answered `NXDOMAIN`) | Add the host. Mind the port, and `http` against `https` |
| `route_not_matched`, `path_not_canonical` | The host is allowed; this method and path are not, or the path is ambiguous (`..`, an encoded `/`) | The rule's `routes` |
| `policy_rejected` | Only rejected (conflicting) policies cover the host | The policies' `Accepted` condition |
| `policy_unknown` | The policy cannot be determined: everything is denied | The [CRD skew guard](#upgrades-and-the-crd-skew-guard) gauges, a [stale gateway](#runbook-gateway-api-stale) or a [stale `boxe-node`](#runbook-boxe-node-api-stale) |
| `credential_refused` | The provider refused the credential (403): namespace not granted, Secret or key missing, IAM role refused | `boxe-egress`'s log line `credential not applied`, with `grpc_code` and the provider's `detail`; `kubectl get credentialgrants` ([Credentials](credentials.md)) |
| `credential_provider_unknown` | The rule's Credential URI names a provider the install does not select (500) | The URI's host, and `credentialProviders` in `boxe-install` |
| `credential_unavailable` | The provider was unavailable or timed out, served an empty value or one with a control character (503) | `boxe-credprovider-k8s` or `boxe-credprovider-aws`; `boxe-egress`'s log and `/readyz` |
| `sigv4_invalid`, `body_too_large` | An AWS request the gateway cannot re-sign, or a body over 1 MiB without a payload hash | `credential.failure` |
| `ingress_rate_limited` | The Sandbox opened too many new ingress hostnames | [The alert below](#runbook-ingress-minting-limits) |
| `extproc_unavailable` | Envoy could not reach its decision process: everything on that pod is denied | The `extproc` container of that pod |

At the Ingress Gateway, every refusal between authenticating the Caller and admitting it is `403 not_allowed` on the wire, so a Caller learns nothing about Sandboxes it may not reach. The precise reason (`caller_not_allowed`, `no_ingress_policy`, `port_not_exposed`, ...) is only in the event; join them by `x-request-id`. [Decision events](../reference/decision-events.md) lists every reason.

**3. Reproduce it offline.** `boxectl explain` decides one request with the gateway's own code, against the policy files, and says which rule decided and why:

```shell
boxectl explain -f policies/ -n research -l boxe.dev/class=model-agent GET https://api.anthropic.com/v1/models
```

For a call to a Sandbox, give the caller and `INGRESS <port>`; it decides with the Ingress Gateway's code and says, for each from entry on the port, why it does or does not match:

```shell
boxectl explain -f policies/ -n research -l boxe.dev/profile=web-app --creator alice --person bob --groups research-team INGRESS 8080
```

Fix the policy, add the case to its `.tests.yaml`, run `boxectl test`, then apply. See [Egress](egress.md).

## Decision events

| Component (`component`) | Where | Stages |
|---|---|---|
| `egress-gateway` | container `extproc` of each `boxe-egress` pod; `extproc_unavailable` from container `envoy` | `connect` (each tunnel), `connection` (each TLS connection in it), `request` (each HTTP request) |
| `dns-relay` | each `boxe-node` pod | `dns` (each query) |
| `ingress-delivery` | each `boxe-node` pod | `delivery` (each delivery to a Sandbox port) |
| `ingress-gateway` | container `extproc` of each `boxe-ingress` pod; `extproc_unavailable` from container `envoy` | `ingress` (each Caller request) |

Each event names the Sandbox (SPIFFE ID, namespace, name, Sandbox and pod UIDs), the decision and its reason, the policy and rule that decided, and the destination. `tunnel_id` joins one tunnel's events; `delivery_id` joins an ingress allow to the node's delivery. A request an Audit policy let through although no route allowed it has `"mode":"Audit"` and `"would_deny":true`. Credentials appear as their Credential URI and whether they were injected. No event ever holds a header value, a query string, a body, a credential, a token or a key.

**Event budget.** Each Sandbox may write 100 events per second, burst 1000, per producer process (`-event-rate`, `-event-burst`). Past it, decisions are still made, enforced and counted, and a `"msg":"boxe.decision.suppressed"` summary with counts by stage, decision and reason is written every 10 seconds, so no denial disappears silently. `-event-rate=0` lifts the limit.

Field-by-field detail is in [Decision events](../reference/decision-events.md).

## Metrics

Every component serves plain HTTP `/metrics`. Labels hold only bounded values, never a host, path or Sandbox name.

| Component | Port | Main metrics |
|---|---|---|
| `boxe-egress`, container `extproc` | 9091 | `boxe_decisions_total{component,stage,decision,reason,verdict,mode}`, `boxe_egress_api_stale`, `boxe_credential_fetches_total{result}`, `boxe_credential_fetch_duration_seconds`, `boxe_egress_ingress_hosts_total{result}`, `boxe_egress_connection_log_lag_bytes`, the event counters |
| `boxe-node` (the node's address) | 9465 | `boxe_decisions_total` for `dns-relay` and `ingress-delivery`, `boxe_node_api_stale`, `boxe_node_table_owned`, `boxe_node_pod_interface_bypasses`, `boxe_node_quarantined_interfaces`, `boxe_node_policy_narrowings_total`, `boxe_node_tunnel_policy_resets_total{phase}`, `boxe_ingress_delivery_open_streams` |
| `boxe-ingress`, container `extproc` | 9091 | `boxe_decisions_total` for `ingress-gateway`, `boxe_ingress_api_stale`, `boxe_ingress_token_keys`, `boxe_ingress_token_key_fetch_errors_total`, `boxe_ingress_delivery_log_lag_bytes` |
| `boxe-ingress`, container `certs` | 9092 | `boxe_ingress_certs_mints_total`, `boxe_ingress_certs_refusals_total{reason}`, `boxe_ingress_certs_live_leaves`, `boxe_ingress_certs_max_leaves`, `boxe_ingress_certs_new_name_rate` |
| `boxe-controller` | 9091 | `boxe_egress_policies{state,reason,mode}`, `boxe_egress_policy_crd_schema_outdated`, `boxe_egress_policy_schema_sentinel_invalid`, `boxe_ingress_policy_schema_sentinel_invalid`, `boxe_egress_policy_status_syncs_total{result}`, `boxe_sandbox_reconciles_total{result}` |
| `boxe-identity` | 9091 | `boxe_identity_token_ready{component="key_pool"\|"issuer_ca"}` |
| Envoy, both gateways | 15021 | Envoy's own stats, at `/stats/prometheus` |

The full list, with every label value, is in [Decision events](../reference/decision-events.md#metrics).

## Alerts

boxe ships alert rules for the Ingress Gateway's minting limits, `boxe-node`'s view of the API, the policy schema guard and rejected policies, Sandbox Token readiness, Credential Provider failures and the decision log: [`deploy/monitoring/prometheus-rules.yaml`](../../deploy/monitoring/prometheus-rules.yaml), a Prometheus Operator `PrometheusRule`. It is not part of the `boxe` chart, because its CRD exists only where the Operator is installed. Apply it yourself, or copy its `spec.groups` into a Prometheus rule file. The rules expect the ports above to be scraped with a `pod` label, including `boxe-controller` and `boxe-identity`.

| Alert | Fires when | Severity | Runbook |
|---|---|---|---|
| `BoxeIngressNewNamesRateLimited` | A `boxe-ingress` replica refused new hostnames as `rate_limited` in every 5-minute window for 10 minutes | warning | [Ingress minting limits](#runbook-ingress-minting-limits) |
| `BoxeIngressLeafCapReached` | A replica refused a new hostname as `cap_reached` | critical | [Ingress minting limits](#runbook-ingress-minting-limits) |
| `BoxeIngressLiveLeavesNearCap` | A replica's live leaves are above 80% of its cap for 5 minutes | warning | [Ingress minting limits](#runbook-ingress-minting-limits) |
| `BoxeEgressSandboxCyclingIngressHostnames` | A `boxe-egress` replica refused a Sandbox's new ingress hostnames for 5 minutes | warning | [Ingress minting limits](#runbook-ingress-minting-limits) |
| `BoxeNodeAPIStale` | A `boxe-node` has been stale for 1 minute | critical | [boxe-node API stale](#runbook-boxe-node-api-stale) |
| `BoxeGatewayAPIStale` | A `boxe-egress` or `boxe-ingress` pod has been stale for 1 minute: it refuses everything | critical | [Gateway API stale](#runbook-gateway-api-stale) |
| `BoxeEgressPolicySchemaGuardDenying` | The EgressPolicy CRD's schema revision is behind, or its schema sentinel is missing or pruned, for 1 minute: all egress is denied | critical | [Policy schema guard](#runbook-policy-schema-guard) |
| `BoxeIngressPolicySentinelInvalid` | The IngressPolicy schema sentinel is missing or pruned for 1 minute: all ingress is refused | critical | [Policy schema guard](#runbook-policy-schema-guard) |
| `BoxePoliciesRejected` | Some EgressPolicy or IngressPolicy has been rejected for 15 minutes | warning | [Rejected policies](#runbook-rejected-policies) |
| `BoxeIdentityTokenNotReady` | `boxe-identity`'s token signing keys or issuer serving CA have been unusable for 5 minutes | critical | [Sandbox Tokens not ready](#runbook-sandbox-tokens-not-ready) |
| `BoxeCredentialProviderFailing` | A `boxe-egress` replica's Credential Provider calls failed (500 or 503) in every 5-minute window for 10 minutes | warning | [Credential Provider failing](#runbook-credential-provider-failing) |
| `BoxeDecisionLogLagging` | A gateway's decision log has been more than 1 MiB behind Envoy's log for 10 minutes | warning | [Decision log lagging](#runbook-decision-log-lagging) |
| `BoxeDecisionEventWriteErrors` | Decision events could not be written, for 5 minutes | warning | [Decision log lagging](#runbook-decision-log-lagging) |

These conditions are also worth alerting on, with rules of your own:

| Condition | Expression | Why |
|---|---|---|
| `boxe-ingress` holds no token keys | `boxe_ingress_token_keys == 0` | Every Sandbox Caller is refused |
| Policy status is going stale | `rate(boxe_egress_policy_status_syncs_total{result="unready"}[10m]) > 0` | `Accepted` conditions stop updating |
| Providers refusing | `boxe_credential_fetches_total{result="403"}` increasing | Usually a missing grant or Secret; the gateway's `credential not applied` log lines name the code and the provider's message |
| A decision process is down | `rate(boxe_decisions_total{reason="extproc_unavailable"}[5m]) > 0` | That gateway pod denies everything |
| CA rotation fails | failed Jobs of CronJob `boxe-ca-rotate` (`kube_job_status_failed` from kube-state-metrics) | A failing run leaves the pool as it is; see [Rotation](#rotation) |
| A sandbox node is not enforcing | the node keeps the taint `boxe.dev/not-enforcing` | No metric; see [Node startup taint](#node-startup-taint) |

### Runbook: ingress minting limits

`boxe-ingress` mints a 15-minute serving certificate (a leaf) per exact hostname, on the first TLS handshake that names it, before any Caller is authenticated. Each replica bounds that with two limits on its `certs` container:

- `--new-name-rate` (1 per second) and `--new-name-burst` (64): a new name, one holding no live leaf on this replica, spends a token. Past it the name is refused `rate_limited`.
- `--max-leaves` (1024): past it every new name is refused `cap_reached` until a leaf expires.

A renewal, or a hostname that already has a leaf, spends nothing and is never refused. A refused hostname gets no certificate, so the Caller's TLS handshake fails. The limits cannot tell a junk name from a real Sandbox's hostname, so **during a flood, a hostname this replica has not certified yet is refused like the junk**, while hostnames already in use keep working. Once the flood stops, a new hostname gets a leaf within one second with the defaults.

**`BoxeIngressNewNamesRateLimited`.** Something is opening TLS with new server names faster than the rate, for 10 minutes without a break.

1. Find the replica: the alert's `pod`. Read its refusals and mints: `kubectl -n boxe-system get --raw /api/v1/namespaces/boxe-system/pods/<pod>:9092/proxy/metrics | grep -E 'boxe_ingress_certs_(refusals|mints)_total'`. Thousands of refusals a minute is a flood. A few a minute, with mints at the rate, is a legitimate load above the rate.
2. Is it a Guest? A Guest reaches `boxe-ingress` only through `boxe-egress`, which limits each Sandbox's new ingress hostnames first. If `BoxeEgressSandboxCyclingIngressHostnames` fires too, the decision events with `"reason":"ingress_rate_limited"` in the `boxe-egress` pods' `extproc` logs name the Sandbox. Deal with that Sandbox: its policy's wildcard rule for the ingress domain, or the Sandbox itself.
3. Otherwise the source is outside boxe: whatever can reach the `boxe-ingress` Service or its external address. boxe has no per-source limit for it. Block the source where it enters: your load balancer, firewall or NetworkPolicy.
4. If the load is legitimate, raise the limits (below).

Callers of hostnames already in use are not affected. Nothing needs restarting afterwards.

**`BoxeIngressLeafCapReached`.** With the defaults the rate holds a flood under the cap (64 + 1 × 900 s = 964 names per leaf lifetime, under 1024). Reaching the cap means the rate was raised without the cap, or a legitimate load needs more live hostnames. New hostnames on that replica fail their handshake until leaves expire, at most 15 minutes. If it is a flood, handle it as above; the cap keeps memory bounded, so do not lift it to get through a flood. If it is legitimate, raise both limits together.

**`BoxeIngressLiveLeavesNearCap`.** Over 80% of the cap has been in use for 5 minutes, before any refusal. A step in `boxe_ingress_certs_mints_total` is a flood the rate is holding; a steady climb is real growth: plan a raise.

**`BoxeEgressSandboxCyclingIngressHostnames`.** One Sandbox opened more than 16 new ingress hostnames, then more than one per 10 seconds, through one egress replica. It gets `429 ingress_rate_limited` and nothing reaches `boxe-ingress`. The events name it. An agent talking to a handful of peers never meets this; a Guest enumerating hostnames does.

#### Raising the limits

Change `--new-name-rate` and `--max-leaves` together, on the `certs` container in `deploy/charts/boxe/templates/boxe-ingress.yaml` (the chart has no value for them), upgrade the `boxe` release, then `kubectl -n boxe-system rollout restart deploy/boxe-ingress`. The restart drops every leaf, so each hostname is minted again on its next handshake.

1. **Size the cap from the rate.** Keep `--new-name-burst + --new-name-rate × 900 < --max-leaves`. For example `--new-name-rate=4` needs a cap above 3664; use 4096.
2. **Raise the memory limit with the cap.** Budget at least 64 MiB plus 100 KiB per leaf for the `certs` container: 256Mi covers the default 1024; 4096 needs about 512Mi. Watch the `envoy` container's memory after the raise too.
3. **The limits are per replica.** A hostname in use is usually minted on every replica, so size each replica for every hostname in use; more replicas do not add room for names.
4. **Leave the egress limit.** `--ingress-new-host-rate` and `--ingress-new-host-burst` on `boxe-egress` bound each Sandbox and do not need raising with these.
5. **Check** that `boxe_ingress_certs_max_leaves` and `boxe_ingress_certs_new_name_rate` show the new values on every replica.

### Runbook: boxe-node API stale

`boxe-node` judges its view of the API from positive proof: its three watches (pods on its node, Sandboxes, EgressPolicies) must be established, and a GET of its own Node object, every 10 seconds with a 5-second timeout, must succeed. When a watch has not been established for 30 seconds, or no heartbeat has succeeded for 30 seconds, it is **stale** (these are the defaults of its [timing flags](../reference/install-settings.md#component-flags); keep them): `boxe_node_api_stale` is 1 and its log says `boxe-node's view of the API is stale` with the reason. While it is stale:

- its DNS relay answers `SERVFAIL` for every name, for every Sandbox on the node (events with reason `policy_unknown`);
- ingress delivery refuses every new stream to that node's Sandboxes;
- the nftables rules are untouched and Tunnels keep carrying connections, because the Egress Gateway decides each one.

It is fresh again once every watch is re-established and a heartbeat has succeeded; the log says `fresh again`. It then resets the tunnels of any Sandbox whose policy narrowed in the meantime.

**`BoxeNodeAPIStale`.**

1. Find the node: the alert's `pod` is that node's `boxe-node`. Its log names the reason (`no successful heartbeat`, or `no established <name> watch`) and any `API heartbeat failed` errors.
2. If every `boxe-node` is stale, the API server is down or unreachable from the sandbox nodes. Fix that; Sandboxes have no DNS until it returns.
3. If one node is stale, check that node's path to the `kubernetes` Service (CNI, kube-proxy) and that `boxe-node` may still GET its own Node.
4. If heartbeats succeed but a watch is not established, an informer cannot list or watch (RBAC, or a CRD it cannot read). The log names it.

Nothing needs restarting afterwards: DNS and delivery come back within seconds of the API answering.

### Runbook: gateway API stale

Each gateway's processor (container `extproc` of `boxe-egress` and of `boxe-ingress`) judges its view of the API the same way: every watch it decides with must be established (Pods, Sandboxes, its policy CRD and its policies; `boxe-ingress` also Nodes), and a GET of its policy CRD, every 10 seconds with a 5-second timeout, must succeed. When either has not been proven for 30 seconds (the same [timing flags](../reference/install-settings.md#component-flags) as `boxe-node`), it is **stale**: `boxe_egress_api_stale` or `boxe_ingress_api_stale` is 1, its log says `boxe-egress's view of the API is stale` (or `boxe-ingress's`) with the reason, `/readyz` fails, and it refuses every new decision:

- `boxe-egress` refuses every CONNECT and every request on an open tunnel (`identity_state_unknown` or `policy_unknown`);
- `boxe-ingress` refuses every request to a Sandbox (`identity_state_unknown` or `policy_unknown`). The People login host does not read the cluster and keeps answering.

So a gateway never admits on a view older than about 30 seconds plus one heartbeat. It is fresh again once every watch is re-established and a heartbeat has succeeded; the log says `fresh again`.

**`BoxeGatewayAPIStale`.**

1. Find the pod: the alert's `pod`. Its `extproc` log names the reason (`no successful heartbeat`, or `no established <name> watch`) and any `API heartbeat failed` errors.
2. If every gateway pod and every `boxe-node` are stale, the API server is down or unreachable. Fix that; egress and ingress are refused until it returns.
3. If one pod is stale, check its node's path to the `kubernetes` Service (CNI, kube-proxy). Its other replicas keep serving.
4. If heartbeats succeed but a watch is not established, an informer cannot list or watch (RBAC, or a CRD it cannot read). The log names it.

Nothing needs restarting afterwards.

### Runbook: policy schema guard

`boxe-egress` trusts an EgressPolicy list only while the `EgressPolicy` CRD carries boxe's schema revision and the sentinel `boxe-system/boxe-schema-sentinel` is intact; `boxe-ingress` trusts IngressPolicies only while the `IngressPolicy` sentinel is intact. Otherwise it denies everything ([why](#upgrades-and-the-crd-skew-guard)). `boxe-controller` reports both.

**`BoxeEgressPolicySchemaGuardDenying`, `BoxeIngressPolicySentinelInvalid`.**

1. After an upgrade, the CRDs were most likely not applied first. Apply this release's: `kubectl apply --server-side -f deploy/charts/boxe/crds/`. Never apply an older release's.
2. If a sentinel was deleted or edited, upgrade the release with the values it has (`helm -n boxe-system upgrade boxe deploy/charts/boxe --reuse-values`), which applies it again. It does not heal itself.
3. The gauges return to 0 within the controller's next round, and the gateways decide again.

### Runbook: rejected policies

A rejected policy (`Accepted` `False`) allows nothing and keeps denying the hosts it names. Its reason is `Invalid` (the message names the field) or `Conflict` (it disagrees with another policy that selects the same Sandboxes; the message names it).

**`BoxePoliciesRejected`.**

```shell
kubectl get egresspolicies,ingresspolicies -A                # the Accepted column is False for a rejected one
kubectl -n <namespace> describe egresspolicy <name>           # the Accepted condition's reason and message
```

Fix each policy, checking it offline first with `boxectl lint` and `boxectl test` ([Egress](egress.md)), or delete it. The alert waits 15 minutes so that a policy being fixed does not page.

### Runbook: Sandbox Tokens not ready

`boxe-identity` mints Sandbox Tokens with the key pool in Secret `boxe-identity-token-keys` and serves its issuer with a certificate from the issuer serving CA pool `boxe-identity-issuer-ca`. While either is unusable, `boxe_identity_token_ready{component}` is 0 and it logs `token key pool unusable` or `issuer serving CA unusable` once a minute. Sandbox-to-Sandbox calls, `sandboxJwt` credentials and AWS roles fail; `/readyz` stays ready, because Sandbox Certificates are unaffected.

**`BoxeIdentityTokenNotReady`.**

- `component="key_pool"`: `go run ./cmd/boxe-identity keys list` shows the pool. If the Secret is missing, run the init Job again: `kubectl -n boxe-system delete job -l app.kubernetes.io/name=boxe-identity-init --wait=true`, then `helm -n boxe-system upgrade boxe deploy/charts/boxe --reuse-values`, which creates it again. If no key is active, `activate` one ([Sandbox Token signing keys](#sandbox-token-signing-keys)).
- `component="issuer_ca"`: the pool comes from the rotation job. Check `kubectl -n boxe-system get certificate boxe-identity-issuer-ca` and the logs of the latest `boxe-ca-rotate` Job ([How a CA rotates](#how-a-ca-rotates)).

### Runbook: Credential Provider failing

The Egress Gateway calls a Credential Provider for every request a rule injects a credential into. A provider that answers 500 or 503, times out or cannot be reached fails closed: the request gets 503 `credential_unavailable` and is never sent.

**`BoxeCredentialProviderFailing`.**

1. `boxe-egress`'s log lines `credential not applied` name the gRPC code and the provider's message.
2. Check the provider: `kubectl -n boxe-system get pods -l app.kubernetes.io/name=boxe-credprovider-k8s` (or `-aws`) and its log. `boxe-credprovider-k8s` reads the API server on every call; `boxe-credprovider-aws` calls STS.
3. 403s (refusals: a missing grant, Secret or IAM permission) are not this alert; see `credential_refused` in [Troubleshoot a denied request](#troubleshoot-a-denied-request).

### Runbook: decision log lagging

Each gateway's ext_proc turns Envoy's own log (connections Envoy decided alone, and ingress deliveries) into decision events. The lag gauges are the bytes not yet read; write errors are events that could not be written to stdout. Enforcement does not depend on either: the decisions were made, only their events are late or missing.

**`BoxeDecisionLogLagging`, `BoxeDecisionEventWriteErrors`.**

1. Check the `extproc` container of the alert's `pod`: CPU throttling against its limit, and its log for `connection log` or `delivery log` errors.
2. Write errors mean stdout itself failed: check the node's container runtime and log rotation.
3. A restarted `extproc` resumes from where it stopped, so restarting the container does not lose events; deleting the pod loses what was not yet read.

## Node startup taint

Sandbox nodes join with the taint `boxe.dev/not-enforcing:NoSchedule`. `boxe-node` removes it only after its first rule set is applied and checked, re-checks the rules and the pod interfaces on every kernel change and every 2 seconds, and puts the taint back while the table is missing or not exactly as built, or a pod interface has a bypass (below). It also keeps the taint on a node running Cilium, and records a Warning Event `CiliumNotSupported` on the node, unless boxe is installed with `node.cilium: legacyHostRouting` and the node's cilium-agent reports legacy host routing: the Event says what the agent reported, and a node is tainted for as long as its cilium-agent is down or restarting. An admission policy lets `boxe-node` change only that one taint, only on its own node.

So no new Sandbox is scheduled on a node that cannot confine it. Independently, a standing rule drops all traffic from any pod interface `boxe-node` has not registered, so a pod that does land there has no network until it is registered.

A node that keeps the taint:

```shell
kubectl get nodes -l boxe.dev/sandbox-node=true -o custom-columns=NAME:.metadata.name,TAINTS:.spec.taints[*].key
kubectl -n boxe-system logs <the boxe-node pod on that node>
```

`boxe-node` cannot start without its component certificate, so a node also stays tainted while `boxe-podcert` is down. After a reboot nothing re-taints the node before pods restart; the standing drop is what holds until `boxe-node` registers each pod.

### A quarantined pod interface

`boxe-node` sets a pod's host-side veth down when it finds a hook on it that acts before its rules: an XDP program, a TCX program ahead of its own head program, a tc `ingress` or `clsact` qdisc when its programs are not first on both TCX hooks (a kernel before 6.6, or a failed attach, logged as `attaching boxe's TCX program to a pod interface failed`), an egress hook that could not get the to-Guest check (kernels 6.6 and later), a master or upper device, or an nftables netdev chain or flowtable bound to it. The Sandbox has no network meanwhile, and the node is tainted. The log names the interface and the hook (`bypass of the rule set on a pod interface`), and `boxe_node_pod_interface_bypasses` and `boxe_node_quarantined_interfaces` count them.

```shell
ip -o link show | grep boxe-quarantine          # on the node: quarantined veths
tc qdisc show dev <veth>; ip -d link show <veth>
bpftool net show dev <veth>                     # TCX programs, in order; boxe's are boxe_head (ingress) and boxe_to_guest (egress)
```

`boxe_to_guest` drops every packet sent to the pod that `boxe-node`'s rules did not accept, such as one a CNI's BPF program on another device redirected into the veth. Nothing counts those drops.

Remove the hook, or the tool that put it there. `boxe-node` checks the veth once more, sets it up, restores its routes and removes the taint within seconds. After a restart of `boxe-node` it restores only the host routes to the pod's own address from the mark and logs any other (`routes in its mark were not restored`). A CNI that attaches XDP programs to pod veths, or TCX programs ahead of boxe's, or enslaves them to a bridge (Flannel, the `bridge` plugin, Docker's `docker0`), cannot run on sandbox nodes.

A quarantine outlives `boxe-node`: uninstalling boxe leaves each quarantined veth down and marked. To clear one by hand, as root on the node, set it up, remove the mark and put back its pod's route (the CNI's own, usually a host route to the pod's address):

```shell
ip link set <veth> up
ip link set <veth> alias ""
ip route replace <pod IP> dev <veth> scope link
```

Deleting the pod instead lets the CNI create a fresh veth.

### Table ownership

On kernels 6.9 and later `boxe-node` owns table `inet boxe` (`boxe_node_table_owned` is 1), and `nft` from any other process is refused with `Operation not permitted`. To remove the table by hand, stop `boxe-node` on the node first. On an older kernel the table is built unowned (`-table-owner=auto`) and `boxe-node` repairs any change within seconds; set `node.tableOwner: require` to keep such nodes tainted instead.

### NetworkPolicy on Sandbox pods

A NetworkPolicy that selects a Sandbox pod whose host veth carries tc filters or TCX programs behind `boxe-node`'s head program, as a CNI's NetworkPolicy enforcement puts there, has no effect on that pod. `boxe-node` says so with a Warning Event on the policy, reason `NotAppliedToSandboxes`, one per node, written again every 30 minutes while it holds:

```shell
kubectl -n <namespace> describe networkpolicy <name>
kubectl -n <namespace> get events --field-selector reason=NotAppliedToSandboxes
```

Confine those Sandboxes with EgressPolicy and IngressPolicy instead; the Event needs no action otherwise. To keep it from appearing, narrow the policy's `podSelector` so that it no longer selects Sandbox pods (those made from a SandboxClass carry `boxe.dev/class`, which a `DoesNotExist` expression excludes).

## Rotation

cert-manager issues every CA root and renews it, with a new key, `ca.renewBefore` (90 days) before it expires (`ca.duration`, 5 years). The CronJob `boxe-ca-rotate` moves the signers onto each new root without an outage. The two keys that are not CAs are created once by init Jobs.

| Key or CA | cert-manager `Certificate` (source Secret `<pool>-source`) | Pool Secret the signer reads | Signs | Age-in / age-out (`ca.*`) |
|---|---|---|---|---|
| Component CA | `boxe-podcert-ca` | `boxe-podcert-ca` | Every component's certificate (24 hours) | 10 minutes / 25 hours |
| Sandbox CA | `boxe-identity-ca` | `boxe-identity-ca` | Sandbox Certificates (1 hour) | 10 minutes / 2 hours |
| Token issuer serving CA | `boxe-identity-issuer-ca` | `boxe-identity-issuer-ca` | The token issuer's HTTPS certificate (24 hours) | 10 minutes / 25 hours |
| Ingress serving CA | `boxe-ingress-serving-ca` | `boxe-ingress-serving-ca` | Per-hostname ingress certificates (15 minutes) | 24 hours / 30 minutes |
| Egress MITM CA | `boxe-egress-mitm-ca` | `boxe-egress-mitm-ca` | The certificates the Guest sees on inspected TLS (15 minutes) | 7 days / 30 minutes |

| Key | Secret | Rotation |
|---|---|---|
| Sandbox Token signing keys | `boxe-identity-token-keys` (Job `boxe-identity-init`) | Overlapping, with `boxe-identity keys` |
| People session key | `boxe-ingress-session-key` (Job `boxe-ingress-init`) | Overlapping, with `boxe-ingress-extproc session-key` |

### How a CA rotates

Every minute, `boxe-ca-rotate` compares each source Secret with its pool:

1. **Added.** A root the pool does not hold joins it, inactive, and is published in the CA's ClusterTrustBundle next to the signing root. Verifiers start trusting it.
2. **Activated.** After the age-in period it becomes the signing CA, and the previous one retires.
3. **Removed.** After the age-out period, longer than any certificate the retired CA signed, the retired CA leaves the pool and the bundle.

The signers watch their pool and switch without a restart. A run that finds a source or pool it cannot use, such as a root that is not a CA, a key that does not match, or an ingress root without the name constraints, changes nothing and fails; the Job's failure is the signal, so alert on failed `boxe-ca-rotate` Jobs. `ca.renewBefore` must exceed the longest age-in plus age-out, so an old root never expires while still trusted.

To see where each CA stands:

```shell
kubectl -n boxe-system logs -l app.kubernetes.io/name=boxe-ca-rotate --tail=-1 | grep 'CA pool rotated'
kubectl -n boxe-system get secret boxe-identity-ca -o jsonpath='{.data.pool\.json}' | base64 -d | jq '{ActiveForSigning, CAs: [.CAs[] | {ID, AddedAt, RetiredAt}]}'
```

**Rotate now**, for example after a change of `ca.duration`: ask cert-manager for a new root with `cmctl renew -n boxe-system <certificate>`, or delete its source Secret (`kubectl -n boxe-system delete secret <pool>-source`), which cert-manager issues again. The rotation then runs as above.

**A compromised CA key** must stop being trusted at once, so skip the overlap: upgrade with that CA's `ageIn` and `ageOut` set to `1m`, rotate it now, wait for the job to log `removed` for the old CA, then restore the values. Every new handshake with a certificate the old root signed then fails. A bundle is checked only at the handshake, so connections opened before stay up until they close or their certificate expires: once the bundles have reloaded (a minute or two), restart what holds them, `boxe-egress` for the Sandbox CA (Tunnel connections) and every component for the component CA.

**Egress MITM CA.** A Guest's bundle file follows the Guest bundle, and with the base image so do the system store and nested containers already running, but a process keeps the roots it loaded. So a process started before a new root was published, `dockerd` among them (it pulls images through inspected registries), does not trust it, and once that root signs, its inspected TLS fails until the process restarts or the Sandbox is recreated. New processes are unaffected. The 7-day age-in gives Sandboxes time to be replaced. Each such pod gets a Warning Event, reason `TrustBundleStale`, when the root is added and again when it signs:

```shell
kubectl get events -A --field-selector reason=TrustBundleStale
```

**Public roots.** Guests trust the public roots through the Guest bundle `boxe.dev:guest-trust:primary`, which `boxe-ca-rotate` joins from every `boxe.dev/public-roots` bundle. If those are deleted, or hold no certificate, the job keeps the Guest bundle as it was (still adding new interception roots) and fails, so Guests are unaffected; publish them again (`hack/public-roots.sh`). With no Guest bundle at all, no Sandbox pod starts: its trust volume cannot be mounted (`FailedMount`).

**Ingress serving CA.** Callers outside the cluster install the new root themselves: during the 24-hour age-in, ClusterTrustBundle `boxe.dev:ingress-serving:primary` holds both roots, so give Callers that bundle. In-cluster Callers that project it, and `boxe-egress` for Sandbox-to-Sandbox calls, pick it up on their own. Changing the ingress domain changes the root's name constraint, so cert-manager issues a new root, and the gateway refuses to serve from the old one: upgrade with `ca.ingressServing.ageIn: 0s` so the new root signs at once, and restore it afterwards.

### Sandbox Token signing keys

`boxe-identity keys` edits the key pool in Secret `boxe-identity-token-keys`, with your kubeconfig. `boxe-identity` picks up each change without a restart. Run it from the repository (`go run ./cmd/boxe-identity keys ...`) or from the `boxe-identity` image; it takes `--context`, `--kubeconfig` and `--namespace`.

```shell
go run ./cmd/boxe-identity keys list
go run ./cmd/boxe-identity keys add                          # new key: published, not signing
# wait at least 60 s, until every relying party has refetched the JWKS
go run ./cmd/boxe-identity keys activate --key-id <new kid>  # signs from now on
kubectl -n boxe-system logs deploy/boxe-identity | grep 'token key pool loaded'
# every replica must log the pool with "active":"<new kid>" before you go on
go run ./cmd/boxe-identity keys retire --key-id <old kid>    # refused while its tokens could be unexpired
```

Tokens signed by the old key keep verifying until `retire`. For a **compromised key**: `add`, `activate`, then `retire --key-id <old> --force`. Every token the old key signed stops verifying at once, so Sandbox-to-Sandbox calls in flight fail until their callers get new tokens. `boxe-egress` caches a token until two minutes before it expires and never caches a refused one.

### People session key

The People session key seals login state, login tickets and session cookies. Its Secret `boxe-ingress-session-key` holds the sealing key (`key`) and, during a rotation, a key only opened with: `next` (coming in) or `previous` (going out). `boxe-ingress` re-reads the Secret every 30 seconds, so each step reaches every replica within a minute or two of the kubelet refreshing the mounted Secret. Rotate it without logging anyone out with `boxe-ingress-extproc session-key`, from the repository or the `boxe-ingress-extproc` image, with your kubeconfig (`--context`, `--kubeconfig`, `--namespace`):

```shell
go run ./cmd/boxe-ingress-extproc session-key add        # a new key in next: opened with, not sealing
# refused for 2 minutes (--propagation), until every replica has it
go run ./cmd/boxe-ingress-extproc session-key activate   # the new key seals; the old one stays as previous
# refused for 30 minutes (--session-ttl), until every session the old key sealed has expired
go run ./cmd/boxe-ingress-extproc session-key retire     # the old key is dropped
go run ./cmd/boxe-ingress-extproc session-key list
```

`--force` skips a wait. For a **compromised key**, `add`, `activate --force` and `retire --force`: everyone whose session the old key sealed logs in again.

## Upgrades and the CRD skew guard

An upgrade is the new release's CRDs, then its chart with the same values. Helm never upgrades a chart's `crds/`, so apply them first (Flux with `upgrade.crds: CreateReplace` and Argo CD do it for you):

```shell
kubectl apply --server-side -f deploy/charts/boxe/crds/
kubectl wait --for=condition=Established crd --all --timeout=60s
helm -n boxe-system upgrade boxe deploy/charts/boxe -f my-values.yaml
```

**CRDs first, then components.** Here is why.

Some `EgressPolicy` fields allow more when absent: `routes`, `paths`, `effects`, the selector's `matchLabels`. An API server holding an older CRD can drop fields it does not know, so a policy written with `routes` could be stored, and enforced, as one that allows every request. boxe refuses to be caught by that, in two ways:

- **The schema revision.** The `EgressPolicy` CRD carries the annotation `boxe.boxeai.github.io/schema-revision`. `boxe-egress` reads it, and while it is missing, unreadable or lower than its own, it decides no policy and **denies all egress**. `boxectl version` prints the revision it was built for.
- **The schema sentinel.** `boxe-system/boxe-schema-sentinel` is an `EgressPolicy` (and an `IngressPolicy` of the same name) that sets every such field. It never selects anything. `boxe-egress` trusts a list of policies only if the sentinel in that same list is intact, so a list decoded under an old schema is never trusted. **If the sentinel is missing, all egress is denied** until it is re-applied; it does not heal itself. `boxe-ingress` does the same with the `IngressPolicy` sentinel and refuses all ingress (`ingress_policy_untrusted`). Never delete the sentinels.

So new components on old CRDs deny everything until the CRDs are updated: fail closed. During an upgrade, watch `boxe_egress_policy_crd_schema_outdated`, `boxe_egress_policy_schema_sentinel_invalid` and `boxe_ingress_policy_schema_sentinel_invalid` on `boxe-controller` return to 0.

**Never apply an older CRD**, not to roll back, not from an older checkout. The policy CRDs keep fields they do not know, but an older CRD may not: while it is in place, any write to a policy (a `kubectl apply`, an edit, another controller) stores it with those fields dropped, permanently. Re-applying the newer CRD does not bring them back. The admission policy `boxe-crd-revision` therefore refuses lowering the `EgressPolicy` CRD's schema revision. Do not remove it to get an older CRD in. The `IngressPolicy` CRD has no revision, so that guard does not cover it; the sentinel still makes `boxe-ingress` refuse rather than admit more.

Because the policy CRDs keep unknown fields, `kubectl apply` does not refuse a misspelled field. boxe marks such a policy Invalid instead: its `Accepted` condition names the field, the policy allows nothing and keeps denying its hosts, and the DNS relay answers none of them. Run `boxectl lint` before applying.

**To roll back, roll back the components and keep the newer CRDs**: `helm -n boxe-system rollback boxe`, which leaves the CRDs alone. Do not apply the older release's `crds/`, and do not let Flux or Argo CD sync an older chart's CRDs. An older `boxe-egress` accepts a higher revision and checks only the sentinel fields it knows. A policy that uses a field the older gateway does not know is Invalid and denies its hosts.

Also when upgrading:

- **Init Jobs.** Each is named by a hash of its spec, so an upgrade that changes one replaces it and it runs again. They never overwrite an existing key.
- **CAs.** An upgrade from a release whose init Jobs made the CA pools keeps those pools: `boxe-ca-rotate` treats each cert-manager root as a new one and rotates onto it, each CA after its age-in (the MITM CA after 7 days).
- **Restarts.** Most configuration is read at start. `kubectl -n boxe-system rollout restart` the Deployments and DaemonSet whose images or configuration changed, and wait for `rollout status`. `boxe-egress` keeps open tunnels across a policy change, not across a restart.
- **Install settings.** `boxe-install` is immutable, and the `boxe` chart refuses an upgrade whose `settings` differ from it, naming the keys, before it applies anything. To change a setting, delete the ConfigMap and upgrade at once with the new values, so the `boxe-sandbox-pod` policy is without it only for that moment:

  ```shell
  kubectl -n boxe-system delete configmap boxe-install && \
    helm -n boxe-system upgrade boxe deploy/charts/boxe -f my-values.yaml
  ```

  Then restart every component. A kubelet keeps an immutable ConfigMap cached while any pod on its node references it, so a restarted pod can get the old copy (`couldn't find key ...`): restart the kubelets, which drops the cache and leaves running pods alone. A new trust domain also needs new CAs.
- **agent-sandbox upgrades** must keep copying a claim's creator stamp and a template's labels onto the pod. Re-run `TestCreatorStamp` (see the [developer guide](../dev/README.md)) after one.
- **Running Sandboxes** keep their trust bundle and certificates. They do not need recreating for an upgrade unless the MITM root changed.

## DNS

boxe sets up no DNS for the ingress domain. The cluster's DNS must answer for it so Guests can call other Sandboxes, and your organisation's DNS needs a wildcard record for people and services outside the cluster. [Install](../install.md#dns-for-the-ingress-domain) has both, with a CoreDNS block.

Inside a Sandbox, DNS is the DNS relay on its node. It answers only names some rule of the Sandbox's policies covers (`NXDOMAIN` otherwise), forwards those to the cluster's resolvers, and answers `SERVFAIL` for everything while `boxe-node` is [stale](#runbook-boxe-node-api-stale). A wildcard rule (`*.example.com`) lets the Guest resolve any one label under that domain, which can carry data to that domain's name servers: prefer exact hosts.

## Known limitations

- **Piped stdin into a Kata exec loses output.** With non-TTY stdin, an exec into a Kata pod loses all output after the first command once stdin ends. `kubectl exec -i` and `boxectl sandbox exec -i` behave the same; interactive shells do not. Pass scripts as arguments.
- **`boxe-node` is privileged and trusted with every Sandbox on its node**, and holds their Sandbox Certificates (valid one hour) in memory. Root on a sandbox node can read them and can change the rules. See [Security](../security.md).
