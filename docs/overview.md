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
| [Agent Substrate](https://github.com/agent-substrate/substrate) | Security model: external identity, shared gateway with credential injection (reimplemented). |

On top, boxe adds method/path routes and AWS SigV4 re-signing with per-Sandbox IAM roles.

## Who it is for

- **Platform admins** running one Kubernetes cluster for one organisation who want isolated machines for agents without exposing keys.
- **Namespace owners** (one namespace per team, project, or environment) authoring policies and owning Secrets.
- **Agent developers** launching Sandboxes with `boxectl` and running harnesses unchanged with Placeholder keys.

Namespace users are trusted (hard multi-tenancy between hostile namespaces is not a goal). The Guest is never trusted.

## How it works

- **Admin-defined `SandboxClass`es** fix RuntimeClass, allowed images, resource bounds, labels, and Guest security level (`NonRoot`, `Root`, or `Privileged`). Using a class requires RBAC `use` in the namespace.
- **Cilium confinement (`boxe-fence`)** restricts every Sandbox pod to TCP `:8443` to `boxe-egress` and denies all inbound traffic, with zero DaemonSets on sandbox nodes. Inside the VM, a native sidecar (`boxe-forwarder`) transparently redirects Guest TCP and DNS to `boxe-egress:8443`.
- **Shared Egress Gateway (`boxe-egress`)** authenticates Sandboxes by projected audience-scoped ServiceAccount token and pod source IP, serves DNS queries in-process, applies `EgressPolicy` (default-deny), terminates TLS on inspected hosts, and injects credentials from Credential Providers by URI (`boxe-secret://<provider>/<path>`).

## One request, end to end

A harness in Sandbox `agent-1` sends `POST https://api.anthropic.com/v1/messages` with `x-api-key: placeholder-not-a-key`:

1. **DNS:** `boxe-forwarder` sends the Guest's DNS query to `boxe-egress:8443` (`POST /dns-query`); `boxe-egress` answers only names covered by the Sandbox's `EgressPolicy` (`NXDOMAIN` otherwise).
2. **Forward:** `boxe-forwarder` redirects Guest TCP into an HTTP/2 `CONNECT` stream over TLS 1.3 to `boxe-egress:8443`, presenting its pod-bound projected token (`audience: boxe-egress`). Cilium's `boxe-fence` drops any packet that tries to leave the pod directly.
3. **Authenticate & classify:** `boxe-egress` verifies the token via Kubernetes `TokenReview`, matches the pod's live source IP, UID, RuntimeClass, and Sandbox binding, matches the SNI to an `https` rule, and terminates TLS in Envoy with a short-lived leaf trusted by the Guest.
4. **Decide & inject:** `POST /v1/messages` matches the rule's routes (ambiguous paths like `..` or encoded slashes are denied, never normalised). The gateway fetches the key via Credential URI and replaces `x-api-key`.
5. **Connect:** `boxe-egress` dials `api.anthropic.com` directly (never the Guest's dialled IP) and logs a structured decision event referencing only the URI.

```mermaid
flowchart LR
  subgraph node["Sandbox node"]
    subgraph vm["Kata microVM"]
      guest["Guest<br/>harness, Placeholder key"]
      fwd["boxe-forwarder<br/>native sidecar (TCP + DNS)"]
    end
    fence["Cilium boxe-fence<br/>TCP 8443 to boxe-egress only"]
  end
  egress["boxe-egress<br/>auth, DNS, EgressPolicy, TLS, injection"]
  cp["Credential Provider"]
  api["api.anthropic.com"]
  guest -- "TCP + DNS" --> fwd
  fwd -- "TLS 1.3 + H2 (token)" --> fence
  fence --> egress
  egress -- "real key" --> api
  cp -. "key, by Credential URI" .-> egress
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
- [Guides](guides/sandboxes.md) — [Sandboxes](guides/sandboxes.md), [Egress](guides/egress.md), [Credentials](guides/credentials.md), [Operations](guides/operations.md).
- [Security](security.md) — threat model, guarantees, and residual risks.
