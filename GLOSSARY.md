# boxe

A platform for running untrusted agent workloads in microVMs on Kubernetes, where everything the workload sends out is authenticated, policed and credentialed from outside the VM.

## Language

### Workloads

**Sandbox**:
One microVM with one identity, living from creation to deletion. The object is the boxe `Sandbox` (`sandboxes.boxe.samueltorres.github.io`, shortName `box`), named after its identity; `boxe-controller` backs it with a same-named claim. The identity belongs to the Sandbox, never to the pod or VM instance that currently hosts it.
_Avoid_: Actor, worker, agent, session, box (except as the kubectl short name)

**agent-sandbox Sandbox**:
agent-sandbox's own `Sandbox` object (`sandboxes.agents.x-k8s.io`), the backend that runs a Sandbox's pod. Always written out in full; a bare "Sandbox" means the boxe one.

**Guest**:
Everything running inside a Sandbox's microVM. Always assumed hostile, with real root; nothing in the Guest is an enforcement point.
_Avoid_: Workload, container, harness

**Team**:
The unit of policy and secret ownership, one Kubernetes namespace. All Teams belong to one organisation.
_Avoid_: Tenant, atespace

### Egress

**Tunnel**:
The trusted per-Sandbox endpoint on the node, outside the VM, that receives all of a Sandbox's outbound traffic and holds its Sandbox Certificate.
_Avoid_: Sidecar, agent, atunnel

**Egress Gateway**:
The shared service that authenticates each connection by Sandbox Certificate and applies the Egress Policy. The only place real credentials exist.
_Avoid_: Proxy, PEP, router

**Egress Policy**:
A Team-owned set of allow rules for a Sandbox's outbound traffic. Anything unmatched is denied; a Sandbox with no Egress Policy has no egress at all, including DNS.

**Schema sentinel**:
The one EgressPolicy the install creates (`boxe-system/boxe-schema-sentinel`) that sets every field whose absence allows more. It is never an Egress Policy; the Egress Gateway trusts an EgressPolicy LIST only while the sentinel in it is intact (D80). The IngressPolicy of the same name sets every IngressPolicy field, and the Ingress Gateway trusts an IngressPolicy LIST likewise (P5.6, P5.7).

**Verdict**:
What an Egress Policy says about a destination: Inspect (TLS terminated, requests matched and credentials injected), Passthrough (opaque TLS allowed by server name, no injection), or Deny.

**Placeholder**:
A worthless credential value the Guest sends where a real one belongs, which the Egress Gateway replaces or re-signs.
_Avoid_: Phantom credential, dummy key

**Credential Provider**:
A service that turns a credential URI (`boxe-secret://<provider>/<path>`) plus a Sandbox identity into a real credential for the Egress Gateway, registered with the install under the URI's host. It decides by its own default-deny policy whether the Sandbox may have the credential; for Kubernetes Secrets, a Credential Grant and the Secret's opt-in label. Registered in `boxe-install` today; by a cluster-scoped `CredentialProvider` object from P8.3 (ADR 0008).

**Credential URI**:
How an Egress Policy names a credential: `boxe-secret://<provider>/<path>`. The host picks the registered Credential Provider, which alone interprets the path.
_Avoid_: Secret reference, secretRef

**Credential Grant**:
An admin's grant letting the Sandboxes of one Team read the labelled Secrets of named Teams through the `k8s` Credential Provider. Nothing is granted by default, not even a Team's own namespace. Today a key of ConfigMap `boxe-system/boxe-credprovider-k8s-grants` (D91).
_Avoid_: Binding, permission

### Ingress

**Ingress Gateway**:
The shared service through which every Caller reaches a Sandbox's ports. A Sandbox is unreachable by any other path.
_Avoid_: Router

**Caller**:
Whoever makes a request into a Sandbox: a Person (authenticated by the organisation's login), a Service (authenticated by its certificate), or another Sandbox (authenticated by a Sandbox Token).
_Avoid_: Client, user

**Ingress Rule**:
A Sandbox's statement of which Callers may reach which of its ports. With none, nobody can.

### Identity

**Sandbox Token**:
A short-lived signed token naming one Sandbox, minted for the Egress Gateway to present on the Sandbox's behalf to an outside party. Never present in the Guest.
_Avoid_: Actor JWT, JWT-SVID

**Sandbox Certificate**:
A short-lived X.509 certificate naming one Sandbox by SPIFFE ID and unique ID, held by the Tunnel and never present in the Guest.
_Avoid_: SVID, actor cert
