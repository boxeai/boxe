# boxe Glossary

A platform for running untrusted agent workloads in microVMs on Kubernetes, where all outbound traffic is authenticated, policed, and credentialed outside the VM.

## Workloads

- **Sandbox**: One microVM with one stable identity from creation to deletion (`sandboxes.boxe.ai`, shortName `box`), created from a SandboxClass and anchored by a same-named zero-privilege Anchor Pod owned by the Sandbox. Identity belongs to the Sandbox, not its pod or VM. *(Avoid: actor, worker, agent, session)*
- **Anchor Pod**: Zero-privilege distroless Kubernetes Pod (`UID 65532`, all capabilities dropped, deny-all NetworkPolicy) owned by a Sandbox. Provides `kube-scheduler` placement, `ResourceQuota`, immutable `spec.nodeName`, `kubectl logs`, and `boxectl sandbox exec`/`shell` over a per-Pod `emptyDir` Unix socket (`guest.sock`).
- **Runner**: Privileged node DaemonSet (`boxe-runner`) on dedicated sandbox nodes that launches and re-adopts jailed Firecracker microVMs in host systemd transient services, manages XFS `FICLONE` disks and snapshots, enforces per-VM `netns` + `nftables` fences, and terminates Guest egress channels.
- **Snapshot**: A namespaced `SandboxSnapshot` (`sandboxsnapshots.boxe.ai`, shortName `boxsnap`) capturing a Sandbox's full Guest RAM (`mem_file`), VM state (`vmstate`), and XFS-reflinked disks on its node for sub-second template resume or live N-way fork.
- **Fork**: Creating one or more independent Sandboxes from a `SandboxSnapshot` (`spec.fromSnapshot`), each with its own SPIFFE ID, fresh `instanceUID`, fresh `netns`/`nftables` fence, XFS-reflinked drives, and post-restore entropy/identity fixups.
- **SandboxClass**: Cluster-scoped, admin-only typed spec (`sandboxclasses.boxe.ai`, shortName `boxclass`) fixing allowed images, resource bounds, security level, labels, env, disk, readiness, and placement — never a raw pod template. Namespaces need RBAC `use` on it. *(Avoid: template, profile, flavour)*
- **Security level**: What a class permits for the `runc` container inside its Firecracker Guest (never on the host node): `NonRoot` (UID 1000, no capabilities; default), `Root` (UID 0, default + allowed capabilities), or `Privileged` (privileged `runc` container inside the microVM for nested Docker / `kind`).
- **Class labels**: `boxe.ai/class: <class>` (set by boxe) plus the class's own `labels`, used by policies to select Sandboxes. Policies may also select one Sandbox via `boxe.ai/sandbox: <name>` (derived from identity, never set on pods).
- **Guest**: Everything running inside a Sandbox's microVM. Always assumed hostile with real root; never an enforcement point. *(Avoid: workload, container, harness)*
- **Sandbox namespace**: A Kubernetes namespace opted into boxe (`boxe.ai/enabled: "true"`), owning its Sandboxes, SandboxSnapshots, Egress Policies, and Secrets. *(Avoid: team, tenant, atespace)*

## Egress and credentials

- **Forwarder**: Guest process (`boxe-forwarder --plain`) running inside the microVM that transparently redirects Guest TCP and DNS to the host Terminator (`10.200.0.1:8443`) over cleartext HTTP/2 (`h2c`), holding zero tokens or credentials. Convenience component only; never an enforcement point. *(Avoid: tunnel, agent, atunnel)*
- **Egress Gateway**: Shared `boxe-egress` service (`boxe-extproc` `:8443` front-end + loopback Envoy) that authenticates Sandboxes via `boxe-runner` component mTLS, node-bound ServiceAccount `TokenReview`, and a live node-authorizer check against the Anchor Pod, serves DNS queries in-process, applies Egress Policies, and injects real credentials. *(Avoid: proxy, PEP, router)*
- **Egress Policy**: Namespaced allow rules (`EgressPolicy`) for outbound traffic. Default-deny; a Sandbox with no matching policy has no egress, including DNS.
- **Terminator**: Per-VM listener inside `boxe-runner` bound to `10.200.0.1` (`:8443` and `:53`) in the VM's host `netns`. Strips any Guest-supplied identity headers and forwards Guest streams to `boxe-egress:8443` over component mTLS with `boxe-runner`'s node-bound ServiceAccount token and channel metadata `(namespace, sandbox, sandboxUID, instanceUID)`.
- **Verdict**: Policy outcome for a destination: `Inspect` (terminate TLS, match routes, optionally inject credentials), `Passthrough` (opaque TLS by SNI, no injection), or `Deny`.
- **Placeholder**: Worthless value sent by the Guest where a real credential belongs, replaced or re-signed by the Egress Gateway. *(Avoid: phantom credential, dummy key)*
- **Credential URI**: How a policy names a credential: `boxe-secret://<provider>/<path>`. *(Avoid: secretRef)*
- **Credential Provider**: Service registered in `boxe-install`'s `credentialProviders` that resolves a Credential URI + Sandbox SPIFFE ID into a real credential under default-deny policy.
- **Credential Grant**: Admin-defined namespace-policy entry (`boxe-system/boxe-credprovider-k8s-namespace-policy`) allowing Sandboxes in one namespace to read Secrets in named namespaces via `k8s.boxe.ai`. *(Avoid: binding, permission)*

## Identity

- **Sandbox Token**: Short-lived signed RS256 JWT minted by `boxe-identity` for the Egress Gateway or Credential Providers to present on a Sandbox's behalf. Never present in the Guest. *(Avoid: actor JWT, JWT-SVID)*
