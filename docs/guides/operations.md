---
title: Operations
weight: 5
description: Troubleshoot denials, read decision events and metrics, handle alerts, rotate CAs and keys, and upgrade boxe safely.
---

# Operations

Runbook for operating a boxe install in namespace `boxe-system`.

## Troubleshoot a denied request

1. **Read decision events across every replica** (`kubectl logs deploy/...` reads only one pod):

   ```shell
   for p in $(kubectl -n boxe-system get pods -l app.kubernetes.io/name=boxe-egress -o name); do
     kubectl -n boxe-system logs "$p" -c extproc --since=1h
   done | grep '"boxe.decision"' | grep '/ns/research/sandbox/agent-1"' | grep '"decision":"deny"'
   ```

   Guests also see `boxe-deny-reason` in HTTP responses (at `boxe-ingress`, pre-admission refusals return `403 not_allowed` on the wire — correlate the exact event reason via `x-request-id`). DNS denials live in `boxe-node` logs (`"stage":"dns"`).

2. **Map the `reason`** (full table: [Decision events](../reference/decision-events.md)):

   | Reason | Cause | Check |
   |---|---|---|
   | `no_egress_policy` | No `EgressPolicy` selects the Sandbox | Compare `boxectl sandbox get` labels vs. selectors |
   | `not_covered` / `name_not_covered` | Host/port/leg not matched (`NXDOMAIN` for DNS) | Policy `hosts`, `ports`, `http` vs `https` |
   | `route_not_matched` / `path_not_canonical` | Method/path disallowed or ambiguous (`..`, `%2F`) | Rule `routes` |
   | `policy_rejected` | Conflicting or invalid policies | `kubectl get egresspolicies` `Accepted` condition |
   | `policy_unknown` | Stale API view or CRD skew guard | [CRD skew guard](#runbook-policy-schema-guard), [gateway](#runbook-gateway-api-stale), [`boxe-node`](#runbook-boxe-node-api-stale) |
   | `credential_refused` (403) | Provider refused (missing grant, Secret/key, IAM role) | `boxe-egress` `credential not applied` logs; ConfigMap `boxe-credprovider-k8s-namespace-policy` |
   | `credential_provider_unknown` (500) | URI host not in `credentialProviders` | `boxe-install` ConfigMap |
   | `credential_unavailable` (503) | Provider down/slow or empty/control-char value | Provider pods/logs |
   | `sigv4_invalid` / `body_too_large` | Unsignable AWS request or unsigned body >1 MiB | `credential.failure` field |
   | `extproc_unavailable` (503) | Envoy could not reach `extproc` | Gateway pod's `extproc` container |

3. **Reproduce offline:** `boxectl explain -f policies/ -n <ns> -l <labels> <METHOD> <URL>` (or `INGRESS <port>`), add a test case, run `boxectl test`, and apply.

## Decision events, metrics, and alerts

Every enforcement point emits structured JSON `"msg":"boxe.decision"` lines (rate-limited at 100/s burst 1000 per Sandbox with 10 s `"boxe.decision.suppressed"` summaries; no secret values ever logged) and Prometheus `/metrics` (`:9091` on `boxe-extproc`, `boxe-ingress-extproc`, `boxe-controller`, `boxe-identity`; `:9092` on `boxe-ingress` `certs`; `:9465` on `boxe-node`; `:15021/stats/prometheus` on Envoy). Full schemas and metrics: [Decision events](../reference/decision-events.md).

Apply optional Prometheus Operator rules from [`deploy/monitoring/prometheus-rules.yaml`](../../deploy/monitoring/prometheus-rules.yaml) (also consider alerting on `boxe_ingress_token_keys == 0`, `extproc_unavailable` spikes, failed `boxe-ca-rotate` Jobs, and sandbox nodes retaining `boxe.dev/not-enforcing`):

| Alert | Severity | Runbook |
|---|---|---|
| `BoxeIngressNewNamesRateLimited`, `BoxeIngressLeafCapReached`, `BoxeIngressLiveLeavesNearCap`, `BoxeEgressSandboxCyclingIngressHostnames` | warning / critical | [Ingress minting limits](#runbook-ingress-minting-limits) |
| `BoxeNodeAPIStale` | critical | [boxe-node API stale](#runbook-boxe-node-api-stale) |
| `BoxeGatewayAPIStale` | critical | [Gateway API stale](#runbook-gateway-api-stale) |
| `BoxeEgressPolicySchemaGuardDenying`, `BoxeIngressPolicySentinelInvalid` | critical | [Policy schema guard](#runbook-policy-schema-guard) |
| `BoxePoliciesRejected` | warning | [Rejected policies](#runbook-rejected-policies) |
| `BoxeIdentityTokenNotReady` | critical | [Sandbox Tokens not ready](#runbook-sandbox-tokens-not-ready) |
| `BoxeCredentialProviderFailing` | warning | [Credential Provider failing](#runbook-credential-provider-failing) |
| `BoxeDecisionLogLagging`, `BoxeDecisionEventWriteErrors` | warning | [Decision log lagging](#runbook-decision-log-lagging) |

### Runbook: ingress minting limits

`boxe-ingress` `certs` bounds per-replica leaf minting with `--new-name-rate` (1/s), `--new-name-burst` (64), and `--max-leaves` (1024). Existing hostnames renew unaffected; floods block new hostnames until traffic subsides or leaves expire (15 min).

1. Inspect the alerting pod's `:9092/metrics` (`boxe_ingress_certs_refusals_total`, `boxe_ingress_certs_mints_total`) to distinguish a flood from organic growth.
2. If `BoxeEgressSandboxCyclingIngressHostnames` also fires, check `boxe-egress` `extproc` logs for `"reason":"ingress_rate_limited"` to identify the offending Sandbox. Otherwise block the external source at your load balancer/firewall.
3. For legitimate growth, raise `--new-name-rate` and `--max-leaves` together in `deploy/charts/boxe/templates/boxe-ingress.yaml` (keeping `burst + rate × 900 < max-leaves`, sizing `certs` memory at ≥64 MiB + 100 KiB/leaf per replica) and restart `deploy/boxe-ingress`.

### Runbook: boxe-node API stale

`boxe-node` goes stale (`boxe_node_api_stale == 1`) after 30 s without established watches or a successful 10 s Node heartbeat GET. While stale, DNS returns `SERVFAIL` and new ingress deliveries are refused (existing nftables/tunnels continue).

1. Check the alerting `boxe-node` pod's logs for the failing watch or `API heartbeat failed`.
2. If all nodes are stale, fix API server reachability; if one node is stale, inspect its CNI/kube-proxy path to `kubernetes.default` and RBAC. Recovery is automatic once the API responds (no restart needed).

### Runbook: gateway API stale

`boxe-egress` and `boxe-ingress` `extproc` go stale after 30 s without established watches or CRD heartbeat GET, failing `/readyz` and denying all new decisions (`identity_state_unknown` / `policy_unknown`).

1. Check the alerting pod's `extproc` logs for the failing watch or heartbeat error.
2. Fix API server reachability, node networking, or RBAC. Recovery is automatic once the API responds.

### Runbook: policy schema guard

Triggered when the `EgressPolicy` CRD revision is behind or `boxe-system/boxe-schema-sentinel` (EgressPolicy/IngressPolicy) is missing or pruned, causing gateways to deny all traffic.

1. Apply the current release's CRDs: `kubectl apply --server-side -f deploy/charts/boxe/crds/`.
2. If a sentinel was deleted or modified, restore it: `helm -n boxe-system upgrade boxe deploy/charts/boxe --reuse-values`.
3. Confirm the three schema gauges on `boxe-controller` return to `0`.

### Runbook: rejected policies

`kubectl get egresspolicies,ingresspolicies -A` lists `Accepted=False` policies; `kubectl describe` gives the `Invalid` field or `Conflict` details. Fix offline with `boxectl lint` / `boxectl test`, or delete the broken policy.

### Runbook: Sandbox Tokens not ready

`boxe_identity_token_ready{component}` is `0` while token signing keys (`key_pool`) or the issuer serving CA (`issuer_ca`) are unusable (blocking Sandbox-to-Sandbox calls, `sandboxJwt`, and AWS roles; Sandbox Certificates remain unaffected).

- `key_pool`: inspect with `go run ./cmd/boxe-identity keys list`; if the Secret is missing, delete the `boxe-identity-init` Job and run `helm -n boxe-system upgrade boxe deploy/charts/boxe --reuse-values`, or activate a key ([below](#sandbox-token-signing-keys)).
- `issuer_ca`: check `kubectl -n boxe-system get certificate boxe-identity-issuer-ca` and the latest `boxe-ca-rotate` Job logs.

### Runbook: Credential Provider failing

1. Check `boxe-egress` `extproc` logs for `credential not applied` (logs gRPC code and message).
2. Inspect `boxe-credprovider-k8s` (API server latency/errors) or `boxe-credprovider-aws` (STS reachability/throttling) pods and logs. (`403` refusals do not fire this alert.)

### Runbook: decision log lagging

Enforcement is unaffected, but decision events are delayed or failing to write. Check `extproc` CPU throttling and logs (`connection log` / `delivery log` errors), or node container runtime stdout/log-rotation health. Restarting `extproc` resumes from its last offset; deleting the pod drops unread lines.

## Node confinement operations

### Node startup taint

Sandbox nodes join with `boxe.dev/not-enforcing:NoSchedule`. `boxe-node` removes it after verifying `inet boxe` and re-applies it on tamper, bypasses, or Cilium device conflicts. If a node stays tainted, inspect `kubectl -n boxe-system logs <boxe-node-pod>` (also ensure `boxe-podcert` is healthy so `boxe-node` has its component cert).

### A quarantined pod interface

When `boxe-node` finds a pre-netfilter bypass hook on a pod veth (XDP, ahead-of-head TCX, bridge/upper device, MPLS input, netdev chain, or failed `boxe_to_guest` attach), it sets the veth down with ifalias `boxe-quarantine …` and taints the node:

```shell
ip -o link show | grep boxe-quarantine
tc qdisc show dev <veth>; ip -d link show <veth>; bpftool net show dev <veth>
```

Removing the offending hook lets `boxe-node` restore the link and routes automatically. After uninstalling boxe, clear any leftover quarantine manually on the node (or recreate the pod):

```shell
ip link set <veth> up && ip link set <veth> alias "" && ip route replace <pod IP> dev <veth> scope link
```

- **Table ownership:** On kernels 6.9+, `inet boxe` is owned (`boxe_node_table_owned == 1`) so external `nft` writes fail; stop `boxe-node` first to delete it manually. Set `node.tableOwner: require` to keep kernels <6.9 tainted.
- **NetworkPolicy notices:** When `boxe-node`'s TCX head skips CNI NetworkPolicy programs on a Sandbox veth, it emits Warning Event `NotAppliedToSandboxes` on that `NetworkPolicy`. Exclude Sandbox pods (`boxe.dev/class` `DoesNotExist`) to silence it.

## Rotation

cert-manager issues and renews all five CA roots (`ca.duration` 5y, `ca.renewBefore` 90d) into `<pool>-source` Secrets; CronJob `boxe-ca-rotate` rotates each pool Secret with overlap and publishes its `ClusterTrustBundle` before signing begins:

| CA / Key | Pool Secret | Leaf TTL | Age-in / Age-out |
|---|---|---|---|
| Component CA | `boxe-podcert-ca` | 24 h | 10 m / 25 h |
| Sandbox CA | `boxe-identity-ca` | 1 h | 10 m / 2 h |
| Token issuer serving CA | `boxe-identity-issuer-ca` | 24 h | 10 m / 25 h |
| Ingress serving CA | `boxe-ingress-serving-ca` | 15 m | 24 h / 30 m |
| Egress MITM CA | `boxe-egress-mitm-ca` | 15 m | 7 d / 30 m |
| Sandbox Token keys / People session key | `boxe-identity-token-keys` / `boxe-ingress-session-key` | — | Manual CLI overlap (below) |

- **Force CA rotation:** `cmctl renew -n boxe-system <certificate>` (or delete `<pool>-source`).
- **Compromised CA:** Temporarily set that CA's `ageIn` and `ageOut` to `1m`, trigger renewal, wait for `boxe-ca-rotate` to log `removed`, restore values, and restart components holding long-lived mTLS connections (`boxe-egress` for Sandbox CA; all components for Component CA).
- **MITM CA & Guest processes:** Running processes older than the 7-day age-in (e.g. `dockerd`) keep cached roots and receive `TrustBundleStale` Warning Events until restarted or recreated.
- **Public roots:** Re-run `hack/public-roots.sh` after updating pins; if `boxe.dev/public-roots` bundles are missing, `boxe-ca-rotate` keeps existing Guest roots and fails the Job.
- **Ingress serving CA:** Distribute the updated `boxe.dev:ingress-serving:primary` bundle to external Callers during the 24 h age-in. After changing `ingressDomain`, briefly set `ca.ingressServing.ageIn: 0s`.

### Sandbox Token signing keys

```shell
go run ./cmd/boxe-identity keys list
go run ./cmd/boxe-identity keys add                          # wait >=60 s for JWKS refresh
go run ./cmd/boxe-identity keys activate --key-id <new kid>  # verify all replicas log active
go run ./cmd/boxe-identity keys retire --key-id <old kid>    # --force on compromise
```

### People session key

```shell
go run ./cmd/boxe-ingress-extproc session-key add       # wait 2 m (--propagation)
go run ./cmd/boxe-ingress-extproc session-key activate  # wait 30 m (--session-ttl)
go run ./cmd/boxe-ingress-extproc session-key retire    # --force skips waits
```

## Upgrades and the CRD skew guard

Always apply new CRDs first, then upgrade the Helm release (Flux `upgrade.crds: CreateReplace` and Argo CD do this automatically):

```shell
kubectl apply --server-side -f deploy/charts/boxe/crds/
kubectl wait --for=condition=Established crd --all --timeout=60s
helm -n boxe-system upgrade boxe deploy/charts/boxe -f my-values.yaml
```

- **Why CRDs first & never downgrade:** Policy CRDs set `x-kubernetes-preserve-unknown-fields: true`, `EgressPolicy` carries a monotonic `schema-revision` guarded by `boxe-crd-revision`, and gateways reject policy lists unless `boxe-system/boxe-schema-sentinel` returns intact. Running new gateways on old CRDs fails closed until CRDs update; rolling back CRDs could prune widening fields on writes. **To roll back, run `helm -n boxe-system rollback boxe` and keep the newer CRDs.**
- **Changing immutable `boxe-install` settings:** Delete `boxe-install` and immediately upgrade, then restart all boxe components and node kubelets (kubelets cache immutable ConfigMaps while pods reference them):
  ```shell
  kubectl -n boxe-system delete configmap boxe-install && \
    helm -n boxe-system upgrade boxe deploy/charts/boxe -f my-values.yaml
  ```
- **Restarts & agent-sandbox:** Restart deployments whose config/images changed (tunnels do not survive a `boxe-egress` restart). After upgrading `agent-sandbox`, verify `TestCreatorStamp`.

## Known limitations

- **Piped stdin into Kata exec loses output** after EOF on non-TTY stdin (`kubectl exec -i` / `boxectl sandbox exec -i`). Pass scripts as arguments or use interactive `shell`.
