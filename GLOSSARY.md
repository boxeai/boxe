# boxe Glossary

A platform for running untrusted agent workloads in microVMs on Kubernetes, where all outbound traffic is authenticated, policed, and credentialed outside the VM.

## Workloads

- **Sandbox**: One microVM with one stable identity from creation to deletion (`sandboxes.boxe.boxeai.github.io`, shortName `box`), created from a SandboxClass and backed by a same-named claim. Identity belongs to the Sandbox, not its pod or VM. *(Avoid: actor, worker, agent, session)*
- **SandboxClass**: Cluster-scoped, admin-only typed spec (`sandboxclasses.boxe.boxeai.github.io`, shortName `boxclass`) fixing RuntimeClass, allowed images, resource bounds, security level, labels, env, disk, readiness, and placement — never a raw pod template. Namespaces need RBAC `use` on it. *(Avoid: template, profile, flavour)*
- **Security level**: What a class permits inside its Guest (never on the node): `NonRoot` (UID 1000, no capabilities; default), `Root` (UID 0, default + allowed capabilities), or `Privileged` (`privileged: true`, requires Kata `privileged_without_host_devices`).
- **Class labels**: `boxe.dev/class: <class>` (set by boxe) plus the class's own `labels`, used by policies to select Sandboxes. Policies may also select one Sandbox via `boxe.dev/sandbox: <name>` (derived from identity, never set on pods).
- **SandboxPool**: Namespaced `{className, replicas}` keeping warm VMs of one class booted. Claimed only by Sandboxes whose spec is exactly `{className}`. Unclaimed warm VMs have no identity or egress.
- **Warm start / cold start**: Binding a Sandbox to an already-booted `SandboxPool` VM vs. booting a fresh VM (`status.launch`).
- **Template / agent-sandbox Sandbox**: Backend `SandboxTemplate` and `sandboxes.agents.x-k8s.io` objects managed by `boxe-controller` (a bare "Sandbox" always means the boxe CRD).
- **Guest**: Everything running inside a Sandbox's microVM. Always assumed hostile with real root; never an enforcement point. *(Avoid: workload, container, harness)*
- **Team**: One Kubernetes namespace owning its policies and Secrets within a single organisation. *(Avoid: tenant, atespace)*

## Egress and credentials

- **Tunnel**: Trusted per-Sandbox endpoint on the node, outside the VM, carrying outbound TCP to the Egress Gateway under the Sandbox Certificate. *(Avoid: sidecar, agent, atunnel)*
- **Egress Gateway**: Shared Envoy + `ext_proc` service (`boxe-egress`) that authenticates tunnels by Sandbox Certificate, applies Egress Policies, and injects real credentials. *(Avoid: proxy, PEP, router)*
- **Egress Policy**: Team-owned allow rules (`EgressPolicy`) for outbound traffic. Default-deny; a Sandbox with no matching policy has no egress, including DNS.
- **Verdict**: Policy outcome for a destination: `Inspect` (terminate TLS, match routes, optionally inject credentials), `Passthrough` (opaque TLS by SNI, no injection), or `Deny`.
- **Schema sentinel**: Install-created `boxe-system/boxe-schema-sentinel` EgressPolicy/IngressPolicy used to verify the API server is not pruning policy fields.
- **Placeholder**: Worthless value sent by the Guest where a real credential belongs, replaced or re-signed by the Egress Gateway. *(Avoid: phantom credential, dummy key)*
- **Credential URI**: How a policy names a credential: `boxe-secret://<provider>/<path>`. *(Avoid: secretRef)*
- **Credential Provider**: Service registered in `boxe-install`'s `credentialProviders` that resolves a Credential URI + Sandbox SPIFFE ID into a real credential under default-deny policy.
- **Credential Grant**: Admin-defined namespace-policy entry (`boxe-system/boxe-credprovider-k8s-namespace-policy`) allowing Sandboxes in one namespace to read Secrets in named namespaces via `k8s.boxe.dev`. *(Avoid: binding, permission)*

## Ingress and identity

- **Ingress Gateway**: Shared service (`boxe-ingress`) through which all Callers reach a Sandbox's declared ports. *(Avoid: router)*
- **Caller**: Entity making a request into a Sandbox: a Person (OIDC), a Service (component mTLS cert), or another Sandbox (Sandbox Token). *(Avoid: client, user)*
- **Ingress Rule**: Rule in an `IngressPolicy` specifying which Callers may reach which Sandbox ports. Default-deny.
- **Sandbox Certificate**: Short-lived X.509 certificate naming one Sandbox by SPIFFE ID and UIDs, held by the Tunnel and never present in the Guest. *(Avoid: SVID, actor cert)*
- **Sandbox Token**: Short-lived signed RS256 JWT minted by `boxe-identity` for the Egress Gateway or AWS provider to present on a Sandbox's behalf. Never present in the Guest. *(Avoid: actor JWT, JWT-SVID)*
