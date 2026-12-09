---
title: Install settings
weight: 8
description: The boxe-install ConfigMap, operator-tunable component flags, and all labels, annotations, and taints boxe uses.
---

# Install settings

Install configuration lives in immutable ConfigMap `boxe-system/boxe-install` (rendered from Helm `settings.*`) and component flags in [`deploy/charts/boxe/values.yaml`](../../deploy/charts/boxe/values.yaml) / `templates/`. Kubernetes provider grants live separately in its [namespace policy](./credential-providers.md#the-namespace-policy).

## `boxe-install`

Read once at container start (missing keys block startup and fail `boxe-sandbox-pod` admission closed). Authenticated users may `get` it for `boxectl`. Changing a value requires deleting and recreating the ConfigMap plus restarting components ([Operations](../guides/operations.md#upgrades-and-the-crd-skew-guard)).

| Key | Default | Purpose |
|---|---|---|
| `trustDomain` | `boxe.local` | SPIFFE trust domain for components and Sandboxes. |
| `ingressDomain` | `sandboxes.internal` | Base domain for `<port>-<sandbox>.<namespace>.<ingressDomain>` (reserved for `sandboxToken`; ingress CA name-constrained to it). |
| `ingressAudience` | `boxe-ingress` | Sandbox Token `aud` accepted by `boxe-ingress`. |
| `sandboxRuntimeClasses` | `kata-qemu` | Comma-separated allowed Kata `RuntimeClass`es (enforced by admission, `boxe-controller`, `boxe-identity`, `boxe-node`). |
| `credentialProviders` | `[{"name":"k8s.boxe.dev"},{"name":"aws.boxe.dev"}]` | JSON object/array of enabled providers ([details](./credential-providers.md#selecting-providers-credentialproviders)). |

## Component flags

Common operator-tunable flags (Envoy timeouts/buffers live in `deploy/charts/boxe/envoy/`):

| Component | Flags | Chart value / default | Purpose |
|---|---|---|---|
| `boxe-egress` (`extproc`) | `--sigv4-body-limit`, `--ingress-new-host-rate`/`burst`, `--credential-timeout`, `--aws-credential-timeout`, `--token-timeout`, `--event-rate`/`burst`/`summary-interval` | `1048576`, `0.1`/`16`, `4s`/`4.5s`, `100`/`1000`/`10s` | SigV4 buffer cap, per-Sandbox ingress host rate, RPC deadlines, [event budget](./decision-events.md#event-budget). |
| `boxe-ingress` (`extproc`, `certs`) | `--oidc-*`, `--session-ttl`, `--login-host`, `--max-leaves`, `--new-name-rate`/`burst` | `ingress.oidc.*`; `1024`, `1`, `64` | People OIDC login and per-replica serving-cert minting limits. |
| `boxe-node` | `-exempt-namespaces`, `-table-owner`, `-table-check`, `-networkpolicy-check`, `-node-interfaces`, `-port-range`, `-listener-address`, `-dns-upstreams` | `node.exemptNamespaces` (`kube-system,local-path-storage`), `node.tableOwner` (`auto`), `2s`, `10s`, `20000-29999`, `$HOST_IP` | Node confinement exemptions, table ownership (`auto`/`require`/`never`), checks, listener ports/address, DNS upstreams. |
| Freshness & timing (gateways + `boxe-node`) | `-stale-after`, `-heartbeat-interval`, `-heartbeat-timeout`, `-narrowing-window`, `-resync`, `HTTP2_READ_IDLE_TIMEOUT_SECONDS`, `HTTP2_PING_TIMEOUT_SECONDS` | `timing.*`: `30s`, `10s`, `5s`, `90s`, `30s`, `30`, `15` | API freshness and narrowing reset bounds ([node](../guides/operations.md#runbook-boxe-node-api-stale), [gateway](../guides/operations.md#runbook-gateway-api-stale)). Keep production defaults. |
| `boxe-credprovider-aws` | `--sts-endpoint`, `--sts-ca-file`, `--sts-duration`, `--refresh-before` | `credproviderAws.stsEndpoint` (`https://sts.amazonaws.com`), `1h`, `5m` | STS endpoint and caching ([all flags](./credential-providers.md#boxe-credprovider-aws-flags)). |
| `boxe-podcert` / `boxe-controller` | `--max-lifetime` / `--resync` | `24h` / `30s` | Component cert cap / policy status resync. |
| Placement & images | `platform.*`, `image.*`, `envoy.image` | chart values | Control-plane placement (never on sandbox nodes) and image registry/tags. |

## Labels, annotations, and taints

Policies select Sandboxes only on `boxe.dev/` labels; all other pod labels are ignored.

| Key | Target | Meaning & enforcement |
|---|---|---|
| `boxe.dev/class` | Label on Sandbox pods/templates | SandboxClass name. Set only by `boxe-controller` / `agent-sandbox` (`boxe-class-label`). |
| `boxe.dev/<custom>` | Label on Sandbox pods | Up to 8 class-defined policy selection labels. |
| `boxe.dev/sandbox` | Derived selection label (never on pods) | Sandbox identity name (≤63 chars). Forbidden on objects (`boxe-sandbox-label`). |
| `boxe.dev/team: "true"` | Label on Team Namespaces | Opts a namespace into `boxe-controller`'s `boxe-fence` NetworkPolicy (admin-set). |
| `boxe.dev/fenced: "true"` | Label on fenced Namespaces & Sandbox pods | Marks fenced namespaces (`boxe-controller` only) and stamps Sandbox pods immutably at `CREATE` (`boxe-fence-*`). Ignored by policy selectors. |
| `boxe.dev/creator` | Annotation on Sandboxes/claims/pods | Immutable requester username stamped at admission (`boxe-creator-*`); matched by `IngressPolicy` `creator: {}`. |
| `boxe.dev/sandbox-node` | Node label (`"true"`) + taint (`NoSchedule`) | Dedicates nodes to Sandboxes and `boxe-node`. |
| `boxe.dev/not-enforcing` | Node taint (`NoSchedule`) | Set at node join; removed/restored by `boxe-node` on its own node (`boxe-node-own-node-taint`); never tolerable by classes. |
| `boxe.dev/credential-client`, `boxe.dev/trust-bundle`, `boxe.dev/ca-pool`, `boxe.dev/token-key-pool`, `app.kubernetes.io/part-of`, `boxe.boxeai.github.io/schema-*` | Internal `boxe-system` / CRD metadata | Internal NetworkPolicy targeting, bundle/pool markers, and CRD skew guard metadata. |
