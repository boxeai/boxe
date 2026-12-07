---
title: Overview
weight: 1
description: What boxe is, who it is for, how one request leaves a Sandbox, and what boxe does not do.
---

# Overview

boxe runs untrusted agent workloads in microVMs on Kubernetes. The code inside, the Guest, can have real root: it can install packages, run Docker and run any agent harness. Everything it sends out is authenticated, policed and credentialed from outside the VM, and real credentials never enter it.

boxe puts three existing pieces together, none of them forked:

| Piece | What boxe uses it for |
|---|---|
| [Kata Containers](https://github.com/kata-containers/kata-containers) | Each Sandbox is a Kata microVM with its own kernel, run as a normal Kubernetes RuntimeClass. |
| [agent-sandbox](https://github.com/kubernetes-sigs/agent-sandbox) | The backend that creates and deletes each Sandbox's pod. You write boxe's own `Sandbox`; boxe writes the agent-sandbox objects. |
| [Agent Substrate](https://github.com/agent-substrate/substrate)'s security model | Identity held outside the VM, a node-side Tunnel, a shared gateway that authenticates by certificate and injects credentials. Reimplemented. |

On top it adds method and path rules, AWS SigV4 re-signing with per-Sandbox IAM roles, per-Sandbox ingress rules, and authenticated calls from one Sandbox to another.

## Who it is for

- **Platform admins** who run one Kubernetes cluster for one organisation and want to give agents a real machine without giving them the organisation's keys.
- **Teams** (one namespace each) who write the policies for their own Sandboxes and own their own Secrets.
- **Agent developers**, who create Sandboxes with `boxectl` and run their harness unchanged: it calls APIs as usual, with a Placeholder where the key would be.

Team members are trusted; hard multi-tenancy between hostile Teams is not a goal. The Guest is never trusted.

## The model

- **Admins write SandboxClasses.** A Sandbox is made from a `SandboxClass`, which only platform admins write: its RuntimeClass, images, size, labels and security level (`NonRoot`, `Root` or `Privileged`, each inside the VM only). Whoever creates a Sandbox may choose an image, a command, env, a size and its own ports, inside the class's bounds, and nothing that picks a policy. A Team may use a class only where RBAC grants the verb `use` on it.
- **The node enforces.** On the host end of each Sandbox pod's network interface, the one place the Guest cannot reach, `boxe-node` sends every TCP connection to the Sandbox's Tunnel and every DNS query to its DNS relay, and drops everything else.
- **A shared Egress Gateway decides.** The Tunnel carries each connection to `boxe-egress` under the Sandbox's own Sandbox Certificate. The gateway applies the Team's `EgressPolicy` (host, method and path), terminates TLS, and allows or denies each request. Anything no rule allows is denied.
- **Credentials stay out of the Guest.** A rule names a credential by Credential URI (`boxe-secret://<provider>/<path>`). The gateway asks the Credential Provider for it and puts it into the request on the way out; AWS requests are re-signed. The Guest only ever holds Placeholders.
- **Ingress only through the Ingress Gateway.** No one reaches a Sandbox's port directly. `boxe-ingress` authenticates each Caller (a person, a service or another Sandbox) and checks the Sandbox's `IngressPolicy` first. With no policy, nobody gets in.

## One request, end to end

A harness in Sandbox `agent-1` calls `POST https://api.anthropic.com/v1/messages` with `x-api-key: placeholder-not-a-key`.

1. **DNS.** The Guest looks up `api.anthropic.com`. `boxe-node` sends the query to the Sandbox's DNS relay, which answers only names some rule of its policies covers. Any other name gets `NXDOMAIN`.
2. **Tunnel.** The Guest opens a TCP connection. `boxe-node` redirects it to the Sandbox's Tunnel on the node, which opens an mTLS connection to `boxe-egress` with the Sandbox Certificate. The Guest never holds that certificate.
3. **Authenticate.** The gateway verifies the certificate and checks it against the live Sandbox. A Sandbox no `EgressPolicy` selects gets nothing.
4. **Classify.** The TLS server name is covered by an `https` rule, so the gateway terminates TLS with a certificate the Guest trusts and reads the request.
5. **Decide.** The method and path are matched against the rule's routes. `POST /v1/messages` matches. A path an upstream could read differently, such as one with `..` or an encoded slash, is denied, never rewritten.
6. **Inject.** The gateway fetches the key named by the rule's Credential URI from the Credential Provider and replaces `x-api-key` with it.
7. **Connect.** The gateway dials `api.anthropic.com` itself, never the IP address the Guest connected to, and sends the request.

Each step that decides writes one structured decision event, which names the Sandbox, the policy and rule, and the credential's URI, never its value.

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

## What boxe does not do

- **No raw TCP or UDP egress.** The Guest reaches the outside only over HTTP(S) through the Egress Gateway, or as TLS passed through by server name. Other UDP and ICMP are dropped.
- **No IPv6.** IPv6 from a Sandbox is dropped.
- **No protocol-aware rules.** Rules see host, port, method and path. They do not parse MCP, GraphQL or request bodies, and routes do not see the query string.
- **No per-program rules.** A policy applies to the whole Sandbox, not to one process in it.
- **No RAM snapshots.** A Sandbox cannot be snapshotted and restored, and a VM is never reused for another Sandbox.
- **No GPUs.** A SandboxClass has no GPU field.

## Status

boxe is pre-release. It is built and tested end to end on a local kind cluster, with Kata's `kata-qemu` runtime, inside a Lima VM. It has not been run on EKS or any managed cluster, and AWS credentials have been tested only against an AWS simulator. Releases publish the chart and signed images for `linux/amd64` and `linux/arm64` ([Install](install.md)); the end-to-end suites run on arm64 only.

## Where next

- [Quickstart](quickstart.md): a local cluster, your first Sandbox, one allowed and one denied request, then your first agent.
- [Install](install.md): install boxe on a cluster that runs Kata and agent-sandbox.
- [Sandboxes](guides/sandboxes.md): classes, security levels, creating Sandboxes.
- [Egress](guides/egress.md): writing EgressPolicies and testing them offline.
- [Credentials](guides/credentials.md): keys, AWS roles and Sandbox Tokens.
- [Ingress](guides/ingress.md): exposing a Sandbox's ports.
- [Security](security.md): the threat model and how each guarantee is tested.
- [Glossary](../GLOSSARY.md): the terms boxe uses.
