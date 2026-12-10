---
title: Roadmap
weight: 4
description: Open work and open questions. Nothing here is built.
---

# Roadmap

Open work only. Remove an item in the same commit that finishes it; the rest of the docs describe what exists today.

## Before v1

### Operations, hardening, and testing

- **Firecracker e2e suite port & `make gate-full`:** Port remaining legacy Kata `kind: Pod` e2e fixtures under `test/e2e/` to Firecracker `Sandbox` CRs (and add `boxectl sandbox snapshot` / `create --from-snapshot` / `pause` / `resume` CLI verbs), then run `make gate-full GATE_TIMING=production` on `boxe-fc-dev`.
- **AWS `sub` check live red run:** Run the cross-namespace IAM role threat-matrix row with its AWS trust-policy mitigation removed.
- **Known e2e flakes to resolve:** `TestCARotation` intermittent failure on amd64; `TestCredentialURIs` intermittent `503` in full runs.
- **Older policy CRD downgrade:** Nothing prevents applying an older, pruning CRD after release; decide whether `x-kubernetes-preserve-unknown-fields` stays once v1alpha1 freezes.

### Bare-metal cloud and real AWS

Everything so far runs on `boxe-fc-dev` with AWS simulated by Floci. Remaining validation on a real cluster/account:
- **EKS 1.37+ cluster** with bare-metal `.metal` Intel/AMD sandbox nodes (`/dev/kvm`, XFS `reflink=1`, `boxe-runner` DaemonSet) and IMDS hop limit 1.
- **Full e2e suite and threat matrix** on bare-metal cloud nodes (including Firecracker Guest RAM secret scanning).
- **Real IRSA-style AWS flow:** Public HTTPS discovery/JWKS endpoint registered as an IAM OIDC provider, live S3 access, cross-namespace role refusal, CloudTrail session-name check, and key rotation.

## After v1

Roughly by payoff:
- Policy advisor turning denied decision events into proposed rules.
- Refreshing Credential Providers (OAuth refresh, GitHub App tokens, token exchange) and Vault / AWS Secrets Manager providers.
- Protocol-aware rules (MCP, GraphQL) and route query-string constraints (requires a new API version once v1alpha1 freezes).
- Egress rate/bandwidth limits and quotas; hostname-bound raw TCP (SSH, databases).
- Presigned URLs, SigV4A, and chunk-signed AWS uploads (`STREAMING-AWS4-HMAC-SHA256-PAYLOAD`).
- Sandbox ingress (if demand warrants a dedicated design); policy-aware model router.
- `imagePullSecrets` and max Sandbox lifetime on `SandboxClass`.
- Per-node pre-baked class templates (replicating or baking snapshots on each sandbox node) and disk-backed hibernate built on `SandboxSnapshot` if there is demand.

*(Never possible in this design: per-program egress rules, which would trust the Guest.)*

