---
title: Operations
weight: 5
description: Troubleshoot denials, read decision events and metrics, handle alerts, rotate CAs and keys, and upgrade boxe safely.
---

# Operations

Runbook for operating a boxe install in namespace `boxe-system`.

## Check the install first

Before any other troubleshooting, run [`boxectl doctor`](../reference/boxectl.md#doctor) against the cluster and the sandbox namespace in question:

```shell
boxectl doctor -n research
```

It reads (never writes) the CRDs, `boxe-install`, the `boxe-system` Deployments and `boxe-runner` DaemonSet, sandbox nodes, trust bundles, and the namespace's labels, `SandboxClass` access, and `EgressPolicy` status, and prints a fix under each `warn` or `fail`. A check your RBAC cannot read is `unknown`, not a pass. It exits `1` when any check fails.

## Troubleshoot a denied request

1. **Read decision events across every replica** (`kubectl logs deploy/...` reads only one pod):

   ```shell
   boxectl events -n research --sandbox agent-1 --decision deny --since 1h
   ```

   Pass `-f` to stream live events or `-o json` for raw NDJSON. Guests also see `boxe-deny-reason` in HTTP responses. DNS denials appear in the same `boxe-egress` `extproc` logs under `"stage":"dns"`.

2. **Map the `reason`** (full table: [Decision events](../reference/decision-events.md)):

   | Reason | Cause | Check |
   |---|---|---|
   | `node_mismatch` (403) | `boxe-runner` claimed a Sandbox whose Anchor Pod is scheduled on a different node | Node-authorizer guard; check `boxe-runner` node binding and Anchor Pod `spec.nodeName` |
   | `no_egress_policy` | No `EgressPolicy` selects the Sandbox | Compare `boxectl sandbox get` labels vs. selectors |
   | `not_covered` / `name_not_covered` | Host/port/leg not matched (`NXDOMAIN` for DNS) | Policy `hosts`, `ports`, `http` vs `https` |
   | `ssrf_blocked` (403) | Upstream host is loopback, link-local/IMDS, or unspecified | Policy target host (blocked even under `*`) |
   | `route_not_matched` / `path_not_canonical` | Method/path disallowed or ambiguous (`..`, `%2F`) | Rule `routes` |
   | `policy_rejected` | Conflicting or invalid policies | `kubectl get egresspolicies` `Accepted` condition |
   | `policy_unknown` | Stale API view or unreadable policy cache | [Gateway stale](#runbook-gateway-api-stale) |
   | `credential_refused` (403) | Provider refused (missing grant, Secret/key, IAM role) | `boxe-egress` `credential not applied` logs; ConfigMap `boxe-credprovider-k8s-namespace-policy` |
   | `credential_provider_unknown` (500) | URI host not in `credentialProviders` | `boxe-install` ConfigMap |
   | `credential_unavailable` (503) | Provider down/slow or empty/control-char value | Provider pods/logs |
   | `sigv4_invalid` / `body_too_large` | Unsignable AWS request or unsigned body >1 MiB | `credential.failure` field |
   | `extproc_unavailable` (503) | Envoy could not reach `extproc` | Gateway pod's `extproc` container |

3. **Explain live or offline:** run `boxectl explain --sandbox <name> -n <ns> <METHOD> <URL>` against the cluster, or reproduce offline with `boxectl explain -f policies/ -n <ns> -l <labels> <METHOD> <URL>`, add a test case, run `boxectl test`, and apply.

## Decision events, metrics, and alerts

Every enforcement point emits structured JSON `"msg":"boxe.decision"` lines (rate-limited at 100/s burst 1000 per Sandbox with 10 s `"boxe.decision.suppressed"` summaries; no secret values ever logged) and Prometheus `/metrics` (`:9091` on `boxe-extproc`, `boxe-controller`, `boxe-identity`, `boxe-runner`; `:15021/stats/prometheus` on Envoy). `boxe-runner` also serves `/healthz` and `/readyz` on `:8081` and emits Kubernetes `Warning` Events on VM and snapshot failures. Full schemas and metrics: [Decision events](../reference/decision-events.md).

Apply optional Prometheus Operator rules from [`deploy/monitoring/prometheus-rules.yaml`](../../deploy/monitoring/prometheus-rules.yaml) (also consider alerting on `extproc_unavailable` spikes and `boxe-ca-publish` unavailability):

| Alert | Severity | Runbook |
|---|---|---|
| `BoxeGatewayAPIStale` | critical | [Gateway API stale](#runbook-gateway-api-stale) |
| `BoxePoliciesRejected` | warning | [Rejected policies](#runbook-rejected-policies) |
| `BoxeIdentityTokenNotReady` | critical | [Sandbox Tokens not ready](#runbook-sandbox-tokens-not-ready) |
| `BoxeCredentialProviderFailing` | warning | [Credential Provider failing](#runbook-credential-provider-failing) |
| `BoxeDecisionLogLagging`, `BoxeDecisionEventWriteErrors` | warning | [Decision log lagging](#runbook-decision-log-lagging) |

### Runbook: gateway API stale

`boxe-egress` `extproc` goes stale after 30 s without established watches or CRD heartbeat GET, failing `/readyz` and denying all new decisions (`identity_state_unknown` / `policy_unknown`).

1. Check the alerting pod's `extproc` logs for the failing watch or heartbeat error.
2. Fix API server reachability, node networking, or RBAC. Recovery is automatic once the API responds.

### Runbook: rejected policies

`kubectl get egresspolicies -A` lists `Accepted=False` policies; `kubectl describe` gives the `Invalid` field or `Conflict` details. Fix offline with `boxectl lint` / `boxectl test`, or delete the broken policy.

### Runbook: Sandbox Tokens not ready

`boxe_identity_token_ready{component}` is `0` while token signing keys (`key_pool`) or the issuer TLS certificate (`issuer_certificate`, Secret `boxe-identity-issuer-tls`) are unusable (blocking `sandboxJwt` and AWS roles).

- `key_pool`: inspect with `go run ./cmd/boxe identity keys list`; if the Secret is missing, delete any existing `boxe-identity-init-*` Job (`kubectl -n boxe-system delete job -l app.kubernetes.io/name=boxe-identity-init`) and run `helm -n boxe-system upgrade boxe deploy/charts/boxe --reuse-values`, or activate a key ([below](#sandbox-token-signing-keys)).
- `issuer_certificate`: check `kubectl -n boxe-system get certificate boxe-identity-issuer-tls boxe-component-ca-intermediate` and latest `CertificateRequest`s (`boxe-identity` reloads the Secret automatically within a minute).

### Runbook: Credential Provider failing

1. Check `boxe-egress` `extproc` logs for `credential not applied` (logs gRPC code and message).
2. Inspect `boxe-credprovider-k8s` (API server latency/errors) or `boxe-credprovider-aws` (STS reachability/throttling) pods and logs. (`403` refusals do not fire this alert.)

### Runbook: decision log lagging

Enforcement is unaffected, but decision events are delayed or failing to write. Check `extproc` CPU throttling and logs (`connection log` errors), or node container runtime stdout/log-rotation health. Restarting `extproc` resumes from its last offset; deleting the pod drops unread lines.

## Rotation

cert-manager manages both CAs: each has a 10-year self-signed root (`rotationPolicy: Never`, key stable across renewal) and a 30-day intermediate renewed with a new key 10 days before expiry. Signers read only intermediate Secrets (never roots) and serve leaf + intermediate; Deployment `boxe-ca-publish` watches the intermediate Secrets and `ClusterTrustBundle`s, publishing the root bundles and merging `boxe.ai/public-roots` + the MITM root into `boxe.ai:guest-trust:primary`. Intermediate renewals require no trust-bundle updates or restarts.

| CA / Key | Root / Intermediate Secret | Signer | Leaf TTL |
|---|---|---|---|
| Component CA | `boxe-component-ca-root` / `-intermediate` | cert-manager (`Issuer boxe-component-ca-intermediate`) | 24 h |
| Egress MITM CA | `boxe-egress-mitm-ca-root` / `-intermediate` | `boxe-egress` (`certminter`) | 15 m |
| Sandbox Token keys | `boxe-identity-token-keys` | — | Manual CLI overlap (below) |

- **Public roots:** Re-run `hack/public-roots.sh` after updating pins; if `boxe.ai/public-roots` bundles are missing, `boxe-ca-publish` keeps existing Guest roots and marks itself unready (`/readyz` returns 503).

### Runbook: a compromised CA root

Re-keying a root has no overlap (certificates signed by the old root stop verifying once bundles reload); run in a maintenance window:

```shell
CA=boxe-egress-mitm-ca   # or boxe-component-ca
kubectl -n boxe-system delete secret $CA-root
kubectl -n boxe-system wait --for=condition=Ready certificate/$CA-root --timeout=2m
kubectl -n boxe-system delete secret $CA-intermediate
kubectl -n boxe-system wait --for=condition=Ready certificate/$CA-intermediate --timeout=2m
kubectl -n boxe-system rollout status deployment/boxe-ca-publish --timeout=2m
```

After bundles reload (~1–2 min), delete the component and issuer Secrets (`boxe-egress-id`, `boxe-runner-id`, `boxe-identity-id`, `boxe-credprovider-k8s-id`, `boxe-credprovider-aws-id`, `boxe-identity-issuer-tls`) so cert-manager reissues them immediately for Component CA, or restart `boxe-egress` for MITM CA (long-lived Guest processes like `dockerd` need a restart or Sandbox recreation after a MITM root re-key).

### Sandbox Token signing keys

```shell
go run ./cmd/boxe identity keys list
go run ./cmd/boxe identity keys add                          # wait >=60 s for JWKS refresh
go run ./cmd/boxe identity keys activate --key-id <new kid>  # verify all replicas log active
go run ./cmd/boxe identity keys retire --key-id <old kid>    # --force on compromise
```

## Upgrades

Always apply new CRDs first, then upgrade the Helm release:

```shell
kubectl apply --server-side -f deploy/charts/boxe/crds/
kubectl wait --for=condition=Established crd --all --timeout=60s
helm -n boxe-system upgrade boxe deploy/charts/boxe -f my-values.yaml
```

- **Why CRDs first & never downgrade:** Policy CRDs keep `x-kubernetes-preserve-unknown-fields: true`, and every reader decodes strictly so unknown fields fail closed as `Invalid`. Applying an older, pruning CRD would silently drop newer fields on writes. **To roll back, run `helm -n boxe-system rollback boxe` and keep the newer CRDs.**
- **Changing `boxe-install` settings:** Change `settings.credentialProviders` in your values and upgrade; `boxe-controller`, `boxe-egress`, `boxe-identity`, and `boxe-runner` restart with the new values (active connections do not survive a `boxe-egress` restart; Firecracker VMs survive a `boxe-runner` rollout in their host systemd scopes). `settings.trustDomain` is fixed at install: the chart and admission policy `boxe-install-settings` refuse to change it, because every identity and CA carries it. Changing it means reinstalling boxe.
- **Live-reloaded and auto-rolled ConfigMaps:** Edits to `boxe-credprovider-k8s-namespace-policy` and `boxe-egress-upstream-ca` are watched live and take effect without restarting Deployments. Changes to `boxe-egress-envoy` roll `boxe-egress` automatically on `helm upgrade` via `boxe.ai/envoy-config-checksum` (active connections do not survive a `boxe-egress` restart).
