# boxe

A platform for running untrusted agent workloads in microVMs on Kubernetes, where everything the workload sends out is authenticated, policed and credentialed from outside the VM.

## Language

### Workloads

**Sandbox**:
One microVM with one identity, living from creation to deletion. The object is the boxe `Sandbox` (`sandboxes.boxe.samueltorres.github.io`, shortName `box`), named after its identity and made from a SandboxClass; `boxe-controller` backs it with a same-named claim. The identity belongs to the Sandbox, never to the pod or VM instance that currently hosts it.
_Avoid_: Actor, worker, agent, session, box (except as the kubectl short name)

**SandboxClass**:
What a Sandbox is made from: a cluster-scoped, admin-only, typed object (`sandboxclasses.boxe.samueltorres.github.io`, shortName `boxclass`) that fixes the RuntimeClass, the default and allowed images, the size and its maximum, the security level, the labels, the env, a disk, a readiness command and placement. It holds no pod template. A namespace may make Sandboxes of a class only where RBAC grants the verb `use` on it there.
_Avoid_: Template (for this), profile, flavour

**Security level**:
What a class lets agent code do to its own Guest, never to the node: `NonRoot` (UID 1000, no capabilities; the default), `Root` (UID 0, the runtime's default capabilities plus the class's additions) or `Privileged` (`privileged: true` inside the VM, which needs the Kata runtime's `privileged_without_host_devices`). Chosen by the class, never by the Sandbox.

**Class labels**:
The `boxe.dev/` labels a class gives every pod it makes, which policies select on: `boxe.dev/class: <class name>`, set by boxe, plus the class's own `labels` for grouping several classes under one policy. Only `boxe-controller` may set `boxe.dev/class`. Besides these, policies may select one Sandbox by `boxe.dev/sandbox: <Sandbox name>`, which boxe derives from the Sandbox's identity and which no pod carries.

**SandboxPool**:
A namespaced `{className, replicas}` that keeps warm VMs of one class booted. A Sandbox whose spec is exactly `{className}` takes one; any other field starts it cold. A warm VM is not a Sandbox: it has no identity and no egress until a Sandbox's claim binds it. The pool follows its class, unlike a Sandbox, which reads its class once.

**Warm start**, **cold start**:
A warm start binds a Sandbox to a VM a SandboxPool already booted; a cold start boots a VM for it. A Sandbox's `status.launch` says which.

**Template**:
agent-sandbox's `SandboxTemplate`, the backend object holding a Sandbox's pod. For a boxe Sandbox, `boxe-controller` renders one per Sandbox from its class (`boxe-<Sandbox UID>`), and one per SandboxPool (`boxe-<SandboxPool UID>`); a hand-written one, with a warm pool and a direct claim, is the admins' escape hatch.

**agent-sandbox Sandbox**:
agent-sandbox's own `Sandbox` object (`sandboxes.agents.x-k8s.io`), the backend that runs a Sandbox's pod. Always written out in full; a bare "Sandbox" means the boxe one.

**Guest**:
Everything running inside a Sandbox's microVM. Always assumed hostile, with real root whatever its security level; nothing in the Guest is an enforcement point.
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
The one EgressPolicy the install creates (`boxe-system/boxe-schema-sentinel`) that sets every field whose absence allows more. It is never an Egress Policy; the Egress Gateway trusts an EgressPolicy LIST only while the sentinel in it is intact. The IngressPolicy of the same name sets every IngressPolicy field, and the Ingress Gateway trusts an IngressPolicy LIST likewise.

**Verdict**:
What an Egress Policy says about a destination: Inspect (TLS terminated, requests matched and credentials injected), Passthrough (opaque TLS allowed by server name, no injection), or Deny.

**Placeholder**:
A worthless credential value the Guest sends where a real one belongs, which the Egress Gateway replaces or re-signs.
_Avoid_: Phantom credential, dummy key

**Credential Provider**:
A service that turns a credential URI (`boxe-secret://<provider>/<path>`) plus a Sandbox identity into a real credential for the Egress Gateway, selected by the install under the URI's host. It decides by its own default-deny policy whether the Sandbox may have the credential; for Kubernetes Secrets, a Credential Grant. Selected by the install setting `credentialProviders`, as Agent Substrate's `--credential-provider`: its name (the host), address and service account in `boxe-system`.

**Credential URI**:
How an Egress Policy names a credential: `boxe-secret://<provider>/<path>`. The host picks the selected Credential Provider, which alone interprets the path.
_Avoid_: Secret reference, secretRef

**Credential Grant**:
An admin's grant letting the Sandboxes of one Team read the Secrets of named Teams through the `k8s` Credential Provider, optionally only those with given labels. Nothing is granted by default, not even a Team's own namespace. An entry of the provider's namespace policy, as Agent Substrate's: the ConfigMap `boxe-system/boxe-credprovider-k8s-namespace-policy`, admin-only and read at the provider's start, each entry naming one Sandbox namespace, the Secret namespaces it may read and an optional `secretSelector`; grants add up.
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
