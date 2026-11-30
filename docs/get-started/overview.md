---
weight: 1
description: What boxe is, the problem it solves, and how one request leaves a Sandbox.
---

# Overview

boxe runs untrusted agent workloads in microVMs on Kubernetes. The workload, the Guest, can be given real root: run Docker, build images and run any agent harness. Everything it sends out is authenticated, policed and credentialed from outside the VM, and real credentials never enter it.

> [!NOTE]
> boxe is pre-release. It is built and tested on a local kind cluster; EKS is the eventual production target. The [implementation plan](../plan/README.md) tracks what is done.

## The problem

An agent that writes and runs code needs a real machine: a shell, a package manager, sometimes a Docker daemon. It also needs to call a model API, read a repository, maybe write to a bucket. Giving it those credentials means any code it runs, or any prompt that steers it, can take them. Confining it with a container or a network policy is not enough when it has root.

boxe takes the opposite approach. The Guest is assumed hostile at all times, and nothing inside the VM is an enforcement point. Instead:

- **Each Sandbox is a Kata microVM** with its own kernel, created through [agent-sandbox](https://github.com/kubernetes-sigs/agent-sandbox). Neither project is forked.
- **Admins say what a Sandbox may be.** A Sandbox names a SandboxClass, which a platform admin writes: its RuntimeClass, images, size, labels, ports and security level (`NonRoot`, `Root` or `Privileged` for Docker, each inside the VM only). Whoever creates the Sandbox may choose an image, env, a size and the command inside those bounds, and nothing that picks a policy. A Team may use a class only where RBAC grants it.
- **The node enforces.** On the host end of the pod's veth, the one place the Guest cannot reach, `boxe-node` sends every TCP connection to the Sandbox's Tunnel and every DNS query to its relay, and drops everything else. See [ADR 0001](../adr/0001-enforce-on-the-node-with-stock-kata.md).
- **A shared Egress Gateway decides.** The Tunnel carries each connection to `boxe-egress` under the Sandbox's own certificate. The gateway applies the Team's EgressPolicy (host, method and path), terminates TLS, and injects the credential the matching rule names.
- **Credentials stay out of the Guest.** A rule names a credential by URI (`boxe-secret://<provider>/<path>`); the Credential Provider registered for that host decides, by its own default-deny policy, whether this Sandbox may have it. The bundled one serves Kubernetes Secrets that an admin's grant and the Secret's own label both allow; other stores plug in as providers. AWS requests are re-signed with short-lived credentials for a role bound to that one Sandbox. The Guest holds only placeholders.

## How one request leaves a Sandbox

1. **DNS.** The Guest resolves `api.anthropic.com`. nftables sends the query to the Sandbox's DNS relay, which answers only for names some rule in its policy covers.
2. **Tunnel.** The Guest connects. nftables redirects the connection to the Sandbox's Tunnel on the node, which opens an mTLS HTTP/2 CONNECT to `boxe-egress` with the Sandbox Certificate.
3. **Authenticate.** The gateway verifies the certificate and refuses a Sandbox no EgressPolicy selects.
4. **Classify.** A TLS server name covered by an `https` rule is intercepted and each request decided. One covered by `tlsPassthrough` is copied through untouched. Anything else is closed.
5. **Decide.** Method and path are matched against the rule's routes. A path an upstream could read differently, such as `..` or an encoded slash, is denied, not normalised.
6. **Inject.** The matching rule's credential replaces the request's header, or the request is re-signed for AWS.
7. **Connect upstream.** The gateway dials the policed hostname itself, never the IP address the Guest supplied.

Every decision is written as a structured decision event, with secret references and never values.

## What else boxe does

- **Ingress.** `boxe-ingress` authenticates Callers (people, components or other Sandboxes) and checks each Sandbox's IngressPolicy before delivering to a declared port.
- **Sandbox to sandbox.** There is no direct pod-to-pod path. One Sandbox reaches another through both gateways, under a Sandbox Token the Egress Gateway mints.
- **`boxectl`.** Checks, explains and lints policy files offline with the gateway's own decision code, and creates Sandboxes of a SandboxClass on your own kubeconfig.

## Vocabulary

boxe uses a small set of terms precisely: **Sandbox** (one microVM with one identity), **SandboxClass** (what a Sandbox is made from), **Guest** (everything inside it), **Team** (a namespace, the unit of policy and secrets), **Tunnel**, **Egress Gateway**, **Credential Provider**. The [glossary](../../GLOSSARY.md) defines each one.

## Next

- [Quickstart](quickstart.md): a Sandbox on a local kind cluster, with one allowed and one denied request.
- [Write an EgressPolicy](../guides/egress-policy.md): rules, routes and credentials, checked with `boxectl`.
- [Architecture](../architecture.md): the full design and its threat model.
