---
title: Roadmap
weight: 4
description: Open work and open questions. Nothing here is built.
---

# Roadmap

Open work only. Remove an item in the same commit that finishes it; the rest of the docs describe what exists today.

## Before v1

### The fence: Cilium NetworkPolicy replacing `boxe-node`

Decided: confine Sandboxes with Cilium NetworkPolicy guarded by admission and remove `boxe-node`. Stage 1 (per-Team `boxe-fence` NetworkPolicy, four `boxe-fence-*` admission policies, Cilium on kind/CI, and `TestFenceThreatMatrix`) is built. Remaining stages:

2. **In-Guest forwarder:** `boxe-guest-init` redirects TCP and DNS to `boxe-egress` using a pod-bound projected token (`aud: boxe-egress`, no RBAC) verified against live pod UID and source IP; DNS relay moves into `boxe-egress`; per-Sandbox stream/reset limits.
3. **Direct ingress:** `boxe-ingress` connects directly to Sandbox ports after re-checking live binding and UIDs.
4. **Remove `boxe-node`:** Delete `cmd/boxe-node`, `internal/enforce`, `internal/nodeagent`, `internal/delivery`, egress Sandbox Certificates, and the startup taint; find a new home for the `privileged_without_host_devices` check; update architecture, security, and install docs.

Open for the fence: testing AWS VPC CNI strict mode with `hack/fence-spike/run.sh`, reply-direction abuse, and host-to-pod access on sandbox nodes (allowed by NetworkPolicy for kubelet probes).

### Operations, hardening, and testing

- **Restrict cert-manager CA `Issuer` callers:** Anyone with RBAC to create `Certificate`s in `boxe-system` can request certs from boxe's CA `Issuer`s; consider an admission check limiting issuers to boxe's own `Certificate`s.
- **Console IngressPolicy parity:** Add `boxectl lint` IngressPolicy checks and `boxectl explain` to `web/console`, plus a full console e2e walk-through.
- **GitOps install verification:** Test installing and upgrading the chart through Flux (`crds: CreateReplace`) and Argo CD.
- **Node-level CPU cap on EKS:** Validate `sandbox_cgroup_only = true` with Cloud Hypervisor (without huge pages) and add a node-side e2e check; locally on kind, CPU limits are enforced inside the Guest only.
- **AWS `sub` check live red run:** Run the cross-Team IAM role threat-matrix row with its AWS trust-policy mitigation removed.
- **Known e2e flakes to resolve:** `TestFailureModes/api-unreachable/boxe-ingress` recovery timeout under full-gate load; `TestCARotation` intermittent failure on amd64; `TestCredentialURIs` intermittent `503` in full runs; Kata huge-page pool accounting when suites leave extra warm-pool VMs running.
- **Older policy CRD downgrade:** Nothing prevents applying an older, pruning CRD after release; decide whether `x-kubernetes-preserve-unknown-fields` stays once v1alpha1 freezes.

*(Made moot once fence Stage 4 lands: `google/nftables` release pin, IPVS on the listener range, `bpf_redirect_peer` bypasses, and `boxe-node` nftables coexistence on EKS.)*

### EKS and real AWS

Everything so far runs on kind with AWS simulated by Floci. Remaining validation on a real cluster/account:
- **EKS 1.37+ cluster** with nested-virtualisation Intel sandbox nodes, Kata + Cloud Hypervisor, IMDS hop limit 1, PodCertificates, and block-mode PVC for Guest Docker storage.
- **Full e2e suite and threat matrix** on EKS (including Cloud Hypervisor RAM secret scanning).
- **Real IRSA-style AWS flow:** Public HTTPS discovery/JWKS endpoint registered as an IAM OIDC provider, live S3 access, cross-namespace role refusal, CloudTrail session-name check, and key rotation.
- **External ingress rate limiting:** Add per-source limits on new hostnames if per-hostname minting stays on the external path.

## After v1

Roughly by payoff:
- Policy advisor turning denied decision events into proposed rules.
- Refreshing Credential Providers (OAuth refresh, GitHub App tokens, token exchange) and Vault / AWS Secrets Manager providers.
- Protocol-aware rules (MCP, GraphQL) and route query-string constraints (requires a new API version once v1alpha1 freezes).
- Egress rate/bandwidth limits and quotas; hostname-bound raw TCP (SSH, databases).
- Presigned URLs, SigV4A, and chunk-signed AWS uploads (`STREAMING-AWS4-HMAC-SHA256-PAYLOAD`).
- Documented A2A sandbox-to-sandbox pattern; policy-aware model router.
- `imagePullSecrets` and max Sandbox lifetime on `SandboxClass`; RAM snapshot/restore when Kata supports it.
- Follow upstream `agent-sandbox` identity and network-policy work if compatible.

*(Never possible in this design: per-program egress rules, which would trust the Guest.)*

## Open questions

- **Ingress hostname scheme:** `<port>-<sandbox>.<namespace>.<ingress-domain>` is provisional pending the two questions below.
- **Public trust for ingress:** A public CA cannot mint certificates per Sandbox hostname.
- **Cross-Sandbox CSRF:** All Sandboxes share one browser site under `<ingress-domain>`, so `SameSite=Lax` does not block cross-Sandbox cookie sends (options: Public Suffix List or per-Sandbox registrable domains).
- **Console scale:** `boxectl console` keeps cluster state in memory (fine for hundreds of Sandboxes; thousands would need a different design).
