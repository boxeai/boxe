---
title: Roadmap
weight: 4
description: Open work and open questions. Nothing here is built.
---

# Roadmap

Open work only. Remove an item in the same commit that finishes it; the rest of the docs describe what exists today.

## Before v1

### Operations, hardening, and testing

- **Fence CNI & edge cases:** Test AWS VPC CNI strict mode with `hack/fence-spike/run.sh`, evaluate reply-direction abuse, and review host-to-pod access on sandbox nodes (allowed by NetworkPolicy for kubelet probes).
- **GitOps install verification:** Test installing and upgrading the chart through Flux (`crds: CreateReplace`) and Argo CD.
- **Node-level CPU cap on EKS:** Validate `sandbox_cgroup_only = true` with Cloud Hypervisor (without huge pages) and add a node-side e2e check; locally on kind, CPU limits are enforced inside the Guest only.
- **AWS `sub` check live red run:** Run the cross-namespace IAM role threat-matrix row with its AWS trust-policy mitigation removed.
- **Known e2e flakes to resolve:** `TestCARotation` intermittent failure on amd64; `TestCredentialURIs` intermittent `503` in full runs.
- **Changing install settings:** Changing `boxe-install` means deleting an immutable ConfigMap, upgrading, and restarting every component and the node kubelets. Decide whether settings that are safe to change (RuntimeClasses, Credential Providers) move out of the immutable ConfigMap, leaving only the trust domain fixed.
- **Older policy CRD downgrade:** Nothing prevents applying an older, pruning CRD after release; decide whether `x-kubernetes-preserve-unknown-fields` stays once v1alpha1 freezes.

### EKS and real AWS

Everything so far runs on kind with AWS simulated by Floci. Remaining validation on a real cluster/account:
- **EKS 1.37+ cluster** with nested-virtualisation Intel sandbox nodes, Kata + Cloud Hypervisor, IMDS hop limit 1, and block-mode PVC for Guest Docker storage.
- **Full e2e suite and threat matrix** on EKS (including Cloud Hypervisor RAM secret scanning).
- **Real IRSA-style AWS flow:** Public HTTPS discovery/JWKS endpoint registered as an IAM OIDC provider, live S3 access, cross-namespace role refusal, CloudTrail session-name check, and key rotation.

## After v1

Roughly by payoff:
- Policy advisor turning denied decision events into proposed rules.
- Refreshing Credential Providers (OAuth refresh, GitHub App tokens, token exchange) and Vault / AWS Secrets Manager providers.
- Protocol-aware rules (MCP, GraphQL) and route query-string constraints (requires a new API version once v1alpha1 freezes).
- Egress rate/bandwidth limits and quotas; hostname-bound raw TCP (SSH, databases).
- Presigned URLs, SigV4A, and chunk-signed AWS uploads (`STREAMING-AWS4-HMAC-SHA256-PAYLOAD`).
- Sandbox ingress (if demand warrants a dedicated design); policy-aware model router.
- `imagePullSecrets` and max Sandbox lifetime on `SandboxClass`; warm VM pools and RAM snapshot/restore when Kata supports it.
- Follow upstream `agent-sandbox` identity and network-policy work if compatible.

*(Never possible in this design: per-program egress rules, which would trust the Guest.)*

