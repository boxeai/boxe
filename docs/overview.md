---
title: Overview
weight: 1
description: What boxe is, who it is for, how a request leaves a Sandbox, and what boxe does not do.
---

# Overview

boxe runs untrusted agent workloads in microVMs on Kubernetes. The code inside (the Guest) can have root, install packages, run Docker, and run any agent harness. Everything leaving the VM is authenticated, policed, and credentialed outside it — real credentials never enter the Guest.

boxe builds on two unmodified foundations:

| Piece | Role |
|---|---|
| [Firecracker](https://firecracker-microvm.github.io/) | Jailed microVM isolation, Full memory + XFS-reflinked disk snapshots, N-way fork, and in-place pause/resume via `boxe-runner`. |
| [Agent Substrate](https://github.com/agent-substrate/substrate) | Security model: external identity, shared gateway with credential injection (reimplemented). |

On top, boxe adds method/path routes, typed `SandboxClass`es, and offline policy testing (`boxectl`).

## Who it is for

- **Platform admins** running one Kubernetes cluster for one organisation who want isolated machines for agents without exposing keys.
- **Namespace owners** (one namespace per team, project, or environment) authoring policies and owning Secrets.
- **Agent developers** launching Sandboxes with `boxectl` and running harnesses unchanged with Placeholder keys.

Namespace users are trusted (hard multi-tenancy between hostile namespaces is not a goal). The Guest is never trusted.

## How it works

- **Admin-defined `SandboxClass`es** fix allowed images, resource bounds, labels, and Guest security level (`NonRoot`, `Root`, or `Privileged`). Using a class requires RBAC `use` in the namespace.
- **Zero-privilege Anchor Pods & `boxe-runner`** keep Kubernetes scheduling, quotas, `kubectl exec`/`logs`, and RBAC intact while `boxe-runner` runs jailed Firecracker microVMs in host systemd transient services (`MemoryMax` cgroup v2) outside the runner's cgroup so rollouts never kill Sandboxes.
- **Host-side confinement (`fence` + `terminator`)** places every VM's `tap0` inside a dedicated host network namespace with default-deny `nftables` allowing only ARP for the gateway pair and TCP/DNS to the per-VM host terminator (`10.200.0.1:8443` / `:53`). Inside the Guest, `boxe-forwarder --plain` transparently redirects TCP and DNS with zero credentials in Guest RAM.
- **Shared Egress Gateway (`boxe-egress`)** authenticates `boxe-runner` over component mTLS plus a node-bound `TokenReview` (`audience: boxe-egress`), enforces a node-authorizer check (`anchorPod.Spec.NodeName == runnerNode`), serves DNS queries in-process, applies `EgressPolicy` (default-deny), terminates TLS on inspected hosts, and injects credentials from Credential Providers by URI (`boxe-secret://<provider>/<path>`).

## One request, end to end

A harness in Sandbox `agent-1` sends `POST https://api.anthropic.com/v1/messages` with `x-api-key: placeholder-not-a-key`:

1. **DNS:** `boxe-forwarder --plain` sends the Guest's DNS query to the host terminator (`10.200.0.1:8443`), which forwards `POST /dns-query` over component mTLS to `boxe-egress:8443`; `boxe-egress` answers only names covered by the Sandbox's `EgressPolicy` (`NXDOMAIN` otherwise).
2. **Forward & fence:** `boxe-forwarder --plain` redirects Guest TCP into an HTTP/2 `CONNECT` stream to `10.200.0.1:8443`. The host `netns`/`nftables` fence drops any packet attempting to bypass the terminator (spoofed IP/MAC, IPv6, direct TCP/UDP, ICMP, or inter-VM traffic). The terminator stamps the channel-bound Sandbox identity + fresh `instance_uid` and forwards over mTLS + node-bound runner token to `boxe-egress:8443`.
3. **Authenticate & classify:** `boxe-egress` verifies `boxe-runner`'s component mTLS cert and `TokenReview`, verifies that the claimed Anchor Pod is live and scheduled on `runnerNode` (refusing cross-node impersonation with `403 node_mismatch`), matches the SNI to an `https` rule, and terminates TLS in Envoy with a short-lived leaf trusted by the Guest.
4. **Decide & inject:** `POST /v1/messages` matches the rule's routes (ambiguous paths like `..` or encoded slashes are denied, never normalised). The gateway fetches the key via Credential URI and replaces `x-api-key`.
5. **Connect:** `boxe-egress` dials `api.anthropic.com` directly (never the Guest's dialled IP) and logs a structured decision event referencing only the URI and `instance_uid`.

```mermaid
flowchart LR
  subgraph node["Sandbox node"]
    subgraph vm["Jailed Firecracker microVM"]
      guest["Guest<br/>harness, Placeholder key"]
      fwd["boxe-forwarder --plain<br/>transparent TCP + DNS (no token)"]
    end
    fence["Host netns + nftables fence<br/>per-VM terminator (mTLS + runner token)"]
  end
  egress["boxe-egress<br/>mTLS + node-authorizer, DNS, EgressPolicy, TLS, injection"]
  cp["Credential Provider"]
  api["api.anthropic.com"]
  guest -- "TCP + DNS" --> fwd
  fwd -- "h2c (10.200.0.1:8443)" --> fence
  fence -- "mTLS + H2 (node-bound token)" --> egress
  egress -- "real key" --> api
  cp -. "key, by Credential URI" .-> egress
```

## Non-goals and limits

- **No raw TCP/UDP or IPv6 egress:** Only HTTP(S) or SNI-matched `tlsPassthrough`; other UDP, ICMP, and IPv6 are dropped.
- **No protocol-aware or query-string rules:** Matching covers host, port, method, and path only (not MCP, GraphQL, bodies, or query strings).
- **No per-program rules:** Policy applies to the whole Sandbox, never an in-Guest process.
- **Single-node snapshots & no GPUs in v1:** `SandboxSnapshot` files live on XFS on the source node (no cross-node migration or GPU passthrough in v1).

## Status

Pre-release. Tested end to end on a two-node `kubeadm` Firecracker cluster (`boxe-fc-dev`) with `v1.18.0`, `/dev/kvm`, and XFS `reflink=1`; bare-metal cloud EKS validation remains open ([roadmap](dev/roadmap.md)). Releases publish the chart and cosign-signed `linux/amd64` + `linux/arm64` images ([Install](install.md)).

## Where next

- [Quickstart](quickstart.md) — local cluster, first Sandbox, and first model-API agent.
- [Install](install.md) — deploy boxe on a Kubernetes cluster.
- [Guides](guides/sandboxes.md) — [Sandboxes](guides/sandboxes.md), [Egress](guides/egress.md), [Credentials](guides/credentials.md), [Operations](guides/operations.md).
- [Security](security.md) — threat model, guarantees, and residual risks.
