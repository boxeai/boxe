---
title: Install settings
weight: 8
description: The boxe-install ConfigMap, operator-tunable component flags, and all labels, annotations, and taints boxe uses.
---

# Install settings

Install configuration lives in ConfigMap `boxe-system/boxe-install` (rendered from Helm `settings.*`) and component flags in [`deploy/charts/boxe/values.yaml`](../../deploy/charts/boxe/values.yaml) / `templates/`. Kubernetes provider grants live separately in its [namespace policy](./credential-providers.md#the-namespace-policy).

## `boxe-install`

Read once at container start (missing keys block startup and fail `boxe-sandbox-pod` admission closed). Authenticated users may `get` it for `boxectl`. `trustDomain` is fixed at install: the chart refuses an upgrade that changes it and admission policy `boxe-install-settings` refuses any other update that does. The other keys change with a `helm upgrade`, which restarts the components that read them ([Operations](../guides/operations.md#upgrades)). Change them through the chart: a direct edit of the ConfigMap reaches admission at once but each component only when it next restarts, and until then that component enforces the list it started with.

| Key | Default | Purpose |
|---|---|---|
| `trustDomain` | `boxe.local` | SPIFFE trust domain for components and Sandboxes. Fixed at install. |
| `sandboxRuntimeClasses` | `kata-qemu` | Legacy ConfigMap key retained for install-settings schema compatibility (Firecracker Anchor Pods run without a Kubernetes `RuntimeClass`). |
| `credentialProviders` | `[{"name":"k8s.boxe.ai"}]` | JSON object/array of enabled providers (add `aws.boxe.ai` or set `addons.identity.enabled=true` to deploy optional identity/AWS STS add-ons; [details](./credential-providers.md#selecting-providers-credentialproviders)). |

## Component flags

Common operator-tunable flags (Envoy timeouts/buffers live in `deploy/charts/boxe/envoy/`):

| Component | Flags | Chart value / default | Purpose |
|---|---|---|---|
| `boxe-egress` (`extproc`) | `--sigv4-body-limit`, `--credential-timeout`, `--aws-credential-timeout`, `--token-timeout`, `--event-rate`/`burst`/`summary-interval` | `1048576`, `4s`/`4.5s`/`4s`, `100`/`1000`/`10s` | SigV4 buffer cap, RPC deadlines, [event budget](./decision-events.md#event-budget). |
| Freshness & API timing | `-stale-after`, `-heartbeat-interval`, `-heartbeat-timeout` (`boxe-egress`); `HTTP2_READ_IDLE_TIMEOUT_SECONDS`, `HTTP2_PING_TIMEOUT_SECONDS` (all API-watching components) | `timing.*`: `30s`, `10s`, `5s`; `30`, `15` | API freshness bounds ([gateway runbook](../guides/operations.md#runbook-gateway-api-stale)). Keep production defaults. |
| `boxe-credprovider-aws` | `--sts-endpoint`, `--sts-ca-file`, `--sts-duration`, `--refresh-before` | `credproviderAws.stsEndpoint` (`https://sts.amazonaws.com`), `1h`, `5m` | STS endpoint and caching ([all flags](./credential-providers.md#boxe-credprovider-aws-flags)). |
| `boxe-controller` | `--resync` | `30s` | Policy status resync. |
| Egress SSRF & add-ons | — | `egress.blockedCidrs: []`, `addons.identity.enabled: false` | Extra CIDRs blocked in `boxe-egress`'s `NetworkPolicy`; enable `boxe-identity` without `aws.boxe.ai`. |
| `boxe-runner` | DaemonSet on `boxe.ai/sandbox-node=true` | `runner.*` | Host Firecracker runner (XFS `/var/lib/boxe`, guest kernel/rootfs paths, systemd scope, per-VM `netns`/`nftables` fence). |
| Placement & images | `platform.*`, `image.*`, `envoy.image` | chart values | Control-plane placement (never on sandbox nodes) and the single `boxe` server image (`<registry>/boxe:<tag>`) + Envoy image. |

## Labels, annotations, and taints

Policies select Sandboxes only on `boxe.ai/` labels; all other pod labels are ignored.

| Key | Target | Meaning & enforcement |
|---|---|---|
| `boxe.ai/class` | Label on Sandbox pods | SandboxClass name. Set only by `boxe-controller` (`boxe-class-label`). |
| `boxe.ai/<custom>` | Label on Sandbox pods | Up to 8 class-defined policy selection labels. On a Sandbox pod, set only by `boxe-controller` (`boxe-class-label`). |
| `boxe.ai/sandbox` | Derived selection label (never on pods) | Sandbox identity name (≤63 chars). Forbidden on objects (`boxe-sandbox-label`). |
| `boxe.ai/enabled: "true"` | Label on sandbox namespaces | Opts a namespace into Sandbox workloads (admin-set). |
| `boxe.ai/vm-spec` | Annotation on Anchor Pods | JSON VM specification rendered by `boxe-controller` and read by `boxe-runner`. |
| `boxe.ai/paused` | Annotation on Anchor Pods | Mirrors `Sandbox.spec.paused` (`"true"`/`"false"`) for `boxe-runner` vCPU pause/resume. |
| `boxe.ai/node` | Label on `SandboxSnapshot` | Immutable node name where the snapshot's memory and XFS-reflinked disks reside (used to pin forked Anchor Pods). |
| `boxe.ai/runner-snapshot` | Finalizer on `SandboxSnapshot` | Held by `boxe-runner` until on-node snapshot files are garbage-collected. |
| `boxe.ai/settings-checksum` | Annotation on `boxe-controller`, `boxe-egress`, `boxe-identity`, `boxe-runner` pods | Hash of the install settings, so an upgrade that changes them restarts these components. |
| `boxe.ai/sandbox-node` | Node label (`"true"`) + taint (`NoSchedule`) | Dedicates nodes to Sandbox microVMs. |
| `boxe.ai/credential-client`, `boxe.ai/trust-bundle`, `boxe.ai/token-key-pool`, `boxe.ai/ca-root`, `boxe.ai/ca-intermediate`, `app.kubernetes.io/part-of` | Internal `boxe-system` metadata | Internal NetworkPolicy targeting and bundle/pool/CA markers. |
