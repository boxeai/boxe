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
   | `policy_unknown` | Stale API view or unreadable policy cache | [Gateway stale](#runbook-gateway-api-stale) or [`boxe-node` stale](#runbook-boxe-node-api-stale) |
   | `credential_refused` (403) | Provider refused (missing grant, Secret/key, IAM role) | `boxe-egress` `credential not applied` logs; ConfigMap `boxe-credprovider-k8s-namespace-policy` |
   | `credential_provider_unknown` (500) | URI host not in `credentialProviders` | `boxe-install` ConfigMap |
   | `credential_unavailable` (503) | Provider down/slow or empty/control-char value | Provider pods/logs |
   | `sigv4_invalid` / `body_too_large` | Unsignable AWS request or unsigned body >1 MiB | `credential.failure` field |
   | `extproc_unavailable` (503) | Envoy could not reach `extproc` | Gateway pod's `extproc` container |

3. **Reproduce offline:** `boxectl explain -f policies/ -n <ns> -l <labels> <METHOD> <URL>` (or `INGRESS <port>`), add a test case, run `boxectl test`, and apply.

## Decision events, metrics, and alerts

Every enforcement point emits structured JSON `"msg":"boxe.decision"` lines (rate-limited at 100/s burst 1000 per Sandbox with 10 s `"boxe.decision.suppressed"` summaries; no secret values ever logged) and Prometheus `/metrics` (`:9091` on `boxe-extproc`, `boxe-ingress-extproc`, `boxe-controller`, `boxe-identity`; `:9092` on `boxe-ingress` `certs`; `:9465` on `boxe-node`; `:15021/stats/prometheus` on Envoy). Full schemas and metrics: [Decision events](../reference/decision-events.md).

Apply optional Prometheus Operator rules from [`deploy/monitoring/prometheus-rules.yaml`](../../deploy/monitoring/prometheus-rules.yaml) (also consider alerting on `boxe_ingress_token_keys == 0`, `extproc_unavailable` spikes, failed `boxe-ca-publish` Jobs, and sandbox nodes retaining `boxe.dev/not-enforcing`):

| Alert | Severity | Runbook |
|---|---|---|
| `BoxeIngressNewNamesRateLimited`, `BoxeIngressLeafCapReached`, `BoxeIngressLiveLeavesNearCap`, `BoxeEgressSandboxCyclingIngressHostnames` | warning / critical | [Ingress minting limits](#runbook-ingress-minting-limits) |
| `BoxeNodeAPIStale` | critical | [boxe-node API stale](#runbook-boxe-node-api-stale) |
| `BoxeGatewayAPIStale` | critical | [Gateway API stale](#runbook-gateway-api-stale) |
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

### Runbook: rejected policies

`kubectl get egresspolicies,ingresspolicies -A` lists `Accepted=False` policies; `kubectl describe` gives the `Invalid` field or `Conflict` details. Fix offline with `boxectl lint` / `boxectl test`, or delete the broken policy.

### Runbook: Sandbox Tokens not ready

`boxe_identity_token_ready{component}` is `0` while token signing keys (`key_pool`) or the issuer TLS certificate (`issuer_certificate`, Secret `boxe-identity-issuer-tls`) are unusable (blocking Sandbox-to-Sandbox calls, `sandboxJwt`, and AWS roles; Sandbox Certificates remain unaffected).

- `key_pool`: inspect with `go run ./cmd/boxe-identity keys list`; if the Secret is missing, delete the `boxe-identity-init` Job and run `helm -n boxe-system upgrade boxe deploy/charts/boxe --reuse-values`, or activate a key ([below](#sandbox-token-signing-keys)).
- `issuer_certificate`: check `kubectl -n boxe-system get certificate boxe-identity-issuer-tls boxe-component-ca-intermediate` and latest `CertificateRequest`s (`boxe-identity` reloads the Secret automatically within a minute).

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

cert-manager manages all four CAs: each has a 10-year self-signed root (`rotationPolicy: Never`, key stable across renewal) and a 30-day intermediate renewed with a new key 10 days before expiry. Signers read only intermediate Secrets (never roots) and serve leaf + intermediate; CronJob `boxe-ca-publish` publishes the root `ClusterTrustBundle`s and merges `boxe.dev/public-roots` + the MITM root into `boxe.dev:guest-trust:primary`. Intermediate renewals require no trust-bundle updates or restarts.

| CA / Key | Root / Intermediate Secret | Signer | Leaf TTL |
|---|---|---|---|
| Component CA | `boxe-component-ca-root` / `-intermediate` | `boxe-podcert` (plus cert-manager for `boxe-identity-issuer-tls`) | 24 h |
| Sandbox CA | `boxe-sandbox-ca-root` / `-intermediate` | `boxe-identity` | 1 h |
| Ingress serving CA | `boxe-ingress-serving-ca-root` / `-intermediate` | `boxe-ingress` (`certs`) | 15 m |
| Egress MITM CA | `boxe-egress-mitm-ca-root` / `-intermediate` | `boxe-egress` (`certminter`) | 15 m |
| Sandbox Token keys / People session key | `boxe-identity-token-keys` / `boxe-ingress-session-key` | — | Manual CLI overlap (below) |

- **Public roots:** Re-run `hack/public-roots.sh` after updating pins; if `boxe.dev/public-roots` bundles are missing, `boxe-ca-publish` keeps existing Guest roots and fails the Job.
- **Changing `ingressDomain`:** Requires re-keying the ingress serving CA so its name constraints match the new domain (below).

### Runbook: a compromised CA root

Re-keying a root has no overlap (certificates signed by the old root stop verifying once bundles reload); run in a maintenance window:

```shell
CA=boxe-sandbox-ca   # or boxe-component-ca, boxe-ingress-serving-ca, boxe-egress-mitm-ca
kubectl -n boxe-system delete secret $CA-root
kubectl -n boxe-system wait --for=condition=Ready certificate/$CA-root --timeout=2m
kubectl -n boxe-system delete secret $CA-intermediate
kubectl -n boxe-system wait --for=condition=Ready certificate/$CA-intermediate --timeout=2m
kubectl -n boxe-system create job --from=cronjob/boxe-ca-publish ca-publish-now
kubectl -n boxe-system wait --for=condition=Complete job/ca-publish-now --timeout=2m
```

After bundles reload (~1–2 min), restart affected holders: all `boxe-system` workloads for Component CA (and delete `secret/boxe-identity-issuer-tls` to renew it immediately), `boxe-egress` for Sandbox/MITM CA (long-lived Guest processes like `dockerd` need a restart or Sandbox recreation after a MITM root re-key), or `boxe-ingress` + external Callers for Ingress serving CA.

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

## Upgrades

Always apply new CRDs first, then upgrade the Helm release (Flux `upgrade.crds: CreateReplace` and Argo CD do this automatically):

```shell
kubectl apply --server-side -f deploy/charts/boxe/crds/
kubectl wait --for=condition=Established crd --all --timeout=60s
helm -n boxe-system upgrade boxe deploy/charts/boxe -f my-values.yaml
```

- **Why CRDs first & never downgrade:** Policy CRDs keep `x-kubernetes-preserve-unknown-fields: true`, and every reader decodes strictly so unknown fields fail closed as `Invalid`. Applying an older, pruning CRD would silently drop newer fields on writes. **To roll back, run `helm -n boxe-system rollback boxe` and keep the newer CRDs.**
- **Changing immutable `boxe-install` settings:** Delete `boxe-install` and immediately upgrade, then restart all boxe components and node kubelets (kubelets cache immutable ConfigMaps while pods reference them):
  ```shell
  kubectl -n boxe-system delete configmap boxe-install && \
    helm -n boxe-system upgrade boxe deploy/charts/boxe -f my-values.yaml
  ```
- **Restarts & agent-sandbox:** Restart deployments whose config/images changed (tunnels do not survive a `boxe-egress` restart). After upgrading `agent-sandbox`, verify `TestCreatorStamp`.

## Known limitations

- **Piped stdin into Kata exec loses output** after EOF on non-TTY stdin (`kubectl exec -i` / `boxectl sandbox exec -i`). Pass scripts as arguments or use interactive `shell`.
