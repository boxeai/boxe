# boxe Glossary

A platform for running untrusted agent workloads in microVMs on Kubernetes, where all outbound traffic is authenticated, policed, and credentialed outside the VM.

## Workloads

- **Sandbox**: One microVM with one stable identity from creation to deletion (`sandboxes.boxe.boxeai.github.io`, shortName `box`), created from a SandboxClass and backed by a same-named claim. Identity belongs to the Sandbox, not its pod or VM. *(Avoid: actor, worker, agent, session)*
- **SandboxClass**: Cluster-scoped, admin-only typed spec (`sandboxclasses.boxe.boxeai.github.io`, shortName `boxclass`) fixing RuntimeClass, allowed images, resource bounds, security level, labels, env, disk, readiness, and placement — never a raw pod template. Namespaces need RBAC `use` on it. *(Avoid: template, profile, flavour)*
- **Security level**: What a class permits inside its Guest (never on the node): `NonRoot` (UID 1000, no capabilities; default), `Root` (UID 0, default + allowed capabilities), or `Privileged` (`privileged: true`, requires Kata `privileged_without_host_devices`).
- **Class labels**: `boxe.dev/class: <class>` (set by boxe) plus the class's own `labels`, used by policies to select Sandboxes. Policies may also select one Sandbox via `boxe.dev/sandbox: <name>` (derived from identity, never set on pods).
- **Template / agent-sandbox Sandbox**: Backend `SandboxTemplate` and `sandboxes.agents.x-k8s.io` objects managed by `boxe-controller` (a bare "Sandbox" always means the boxe CRD).
- **Guest**: Everything running inside a Sandbox's microVM. Always assumed hostile with real root; never an enforcement point. *(Avoid: workload, container, harness)*
- **Sandbox namespace**: A Kubernetes namespace opted into boxe (`boxe.dev/enabled: "true"`), fenced by `boxe-controller` (`boxe.dev/fenced: "true"`), owning its Sandboxes, Egress Policies, and Secrets. *(Avoid: team, tenant, atespace)*

## Egress and credentials

- **Forwarder**: Native sidecar (`boxe-forwarder`) running inside the microVM that transparently redirects Guest TCP and DNS to the Egress Gateway over HTTP/2 + TLS 1.3. Convenience component only; never an enforcement point. *(Avoid: tunnel, agent, atunnel)*
- **Egress Gateway**: Shared `boxe-egress` service (`boxe-extproc` `:8443` front-end + loopback Envoy) that authenticates Sandboxes by projected audience-scoped ServiceAccount token and pod source IP, serves DNS queries in-process, applies Egress Policies, and injects real credentials. *(Avoid: proxy, PEP, router)*
- **Egress Policy**: Namespaced allow rules (`EgressPolicy`) for outbound traffic. Default-deny; a Sandbox with no matching policy has no egress, including DNS.
- **Verdict**: Policy outcome for a destination: `Inspect` (terminate TLS, match routes, optionally inject credentials), `Passthrough` (opaque TLS by SNI, no injection), or `Deny`.
- **Placeholder**: Worthless value sent by the Guest where a real credential belongs, replaced or re-signed by the Egress Gateway. *(Avoid: phantom credential, dummy key)*
- **Credential URI**: How a policy names a credential: `boxe-secret://<provider>/<path>`. *(Avoid: secretRef)*
- **Credential Provider**: Service registered in `boxe-install`'s `credentialProviders` that resolves a Credential URI + Sandbox SPIFFE ID into a real credential under default-deny policy.
- **Credential Grant**: Admin-defined namespace-policy entry (`boxe-system/boxe-credprovider-k8s-namespace-policy`) allowing Sandboxes in one namespace to read Secrets in named namespaces via `k8s.boxe.dev`. *(Avoid: binding, permission)*

## Identity

- **Sandbox Token**: Short-lived signed RS256 JWT minted by `boxe-identity` for the Egress Gateway or Credential Providers to present on a Sandbox's behalf. Never present in the Guest. *(Avoid: actor JWT, JWT-SVID)*
