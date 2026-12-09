---
title: Overview
weight: 1
description: What boxe is, who it is for, how a request leaves a Sandbox, and what boxe does not do.
---

# Overview

boxe runs untrusted agent workloads in microVMs on Kubernetes. The code inside (the Guest) can have root, install packages, run Docker, and run any agent harness. Everything leaving the VM is authenticated, policed, and credentialed outside it — real credentials never enter the Guest.

boxe builds on three unmodified foundations:

| Piece | Role |
|---|---|
| [Kata Containers](https://github.com/kata-containers/kata-containers) | MicroVM isolation via a standard Kubernetes `RuntimeClass`. |
| [agent-sandbox](https://github.com/kubernetes-sigs/agent-sandbox) | Pod lifecycle backend behind boxe's `Sandbox` and `SandboxClass` CRDs. |
| [Agent Substrate](https://github.com/agent-substrate/substrate) | Security model: external identity, node-side Tunnel, shared gateway with credential injection (reimplemented). |

On top, boxe adds method/path routes, AWS SigV4 re-signing with per-Sandbox IAM roles, per-Sandbox ingress rules, and authenticated Sandbox-to-Sandbox calls.

## Who it is for

- **Platform admins** running one Kubernetes cluster for one organisation who want isolated machines for agents without exposing keys.
- **Teams** (one namespace each) authoring policies and owning Secrets.
- **Agent developers** launching Sandboxes with `boxectl` and running harnesses unchanged with Placeholder keys.

Team members are trusted (hard multi-tenancy between hostile Teams is not a goal). The Guest is never trusted.

## How it works

- **Admin-defined `SandboxClass`es** fix RuntimeClass, allowed images, resource bounds, labels, and Guest security level (`NonRoot`, `Root`, or `Privileged`). Using a class requires RBAC `use` in the namespace.
- **Node & Cilium confinement** routes all Guest TCP to a per-Sandbox Tunnel and all DNS to a per-Sandbox relay, dropping everything else.
- **Shared Egress Gateway (`boxe-egress`)** authenticates tunnels by Sandbox Certificate, applies `EgressPolicy` (default-deny), terminates TLS on inspected hosts, and injects credentials from Credential Providers by URI (`boxe-secret://<provider>/<path>`).
- **Shared Ingress Gateway (`boxe-ingress`)** is the only path into a Sandbox's declared ports, authenticating Callers (People, Services, or other Sandboxes) against `IngressPolicy`.

## One request, end to end

A harness in Sandbox `agent-1` sends `POST https://api.anthropic.com/v1/messages` with `x-api-key: placeholder-not-a-key`:

1. **DNS:** `boxe-node`'s DNS relay answers only names covered by the Sandbox's `EgressPolicy` (`NXDOMAIN` otherwise).
2. **Tunnel:** `boxe-node` redirects Guest TCP to the Sandbox's Tunnel, which opens an mTLS `CONNECT` to `boxe-egress` presenting the Sandbox Certificate (never inside the Guest).
3. **Authenticate & classify:** `boxe-egress` verifies the certificate and live UIDs, matches the SNI to an `https` rule, and terminates TLS with a short-lived leaf trusted by the Guest.
4. **Decide & inject:** `POST /v1/messages` matches the rule's routes (ambiguous paths like `..` or encoded slashes are denied, never normalised). The gateway fetches the key via Credential URI and replaces `x-api-key`.
5. **Connect:** `boxe-egress` dials `api.anthropic.com` directly (never the Guest's dialled IP) and logs a structured decision event referencing only the URI.

```mermaid
flowchart LR
  subgraph node["Sandbox node"]
    subgraph vm["Kata microVM"]
      guest["Guest<br/>harness, Placeholder key"]
    end
    bn["boxe-node<br/>nftables, Tunnel, DNS relay"]
  end
  egress["boxe-egress<br/>EgressPolicy, TLS, injection"]
  cp["Credential Provider"]
  api["api.anthropic.com"]
  caller["Caller"] --> ingress["boxe-ingress<br/>IngressPolicy"]
  guest -- "every packet" --> bn
  bn -- "mTLS, Sandbox Certificate" --> egress
  egress -- "real key" --> api
  cp -. "key, by Credential URI" .-> egress
  ingress -- "mTLS" --> bn
```

## Non-goals and limits

- **No raw TCP/UDP or IPv6 egress:** Only HTTP(S) or SNI-matched `tlsPassthrough`; other UDP, ICMP, and IPv6 are dropped.
- **No protocol-aware or query-string rules:** Matching covers host, port, method, and path only (not MCP, GraphQL, bodies, or query strings).
- **No per-program rules:** Policy applies to the whole Sandbox, never an in-Guest process.
- **No RAM snapshots, VM reuse, or GPUs.**

## Status

Pre-release. Tested end to end on kind + Kata (`kata-qemu`), with AWS simulated by Floci; EKS and real AWS validation remain open ([roadmap](dev/roadmap.md)). Releases publish the chart and cosign-signed `linux/amd64` + `linux/arm64` images ([Install](install.md)).

## Where next

- [Quickstart](quickstart.md) — local cluster, first Sandbox, and first model-API agent.
- [Install](install.md) — deploy boxe on a Kubernetes cluster.
- [Guides](guides/sandboxes.md) — [Sandboxes](guides/sandboxes.md), [Egress](guides/egress.md), [Credentials](guides/credentials.md), [Ingress](guides/ingress.md), [Operations](guides/operations.md).
- [Security](security.md) — threat model, guarantees, and residual risks.
