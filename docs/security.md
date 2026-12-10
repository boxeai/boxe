---
title: Security
weight: 4
description: boxe's threat model, guarantees, end-to-end test coverage, residual risks, and trust boundaries.
---

# Security

boxe assumes the Guest inside every Sandbox is hostile and keeps all enforcement outside the VM.

## Threat model

- **Adversary:** Arbitrary code with root inside the microVM (at any security level), able to run Docker, reconfigure Guest networking, spoof packets, and inspect Guest memory/filesystem.
- **Out of scope:** Hostile platform admins, hostile namespace users (single organisation; hard multi-tenancy between namespaces is not a goal), and attackers who already hold root on a sandbox node.

## Guarantees

1. **VM boundary & unprivileged Anchor Pods:** Every Sandbox runs inside a jailed Firecracker microVM (`jailer` `pivot_root`, non-root `uid`/`gid`, seccomp level 2, host systemd cgroup v2 `MemoryMax` + `CPUQuota`) on a dedicated tainted sandbox node. Its Kubernetes Anchor Pod runs strictly unprivileged (`runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `automountServiceAccountToken: false`, zero projected tokens, zero `podCertificate` volumes, no host namespaces/`hostPath`, exec-only probes), enforced by `boxe-sandbox-pod`.
2. **Mandatory gateway egress:** `boxe-runner` creates an isolated host network namespace and `tap0` per VM with default-deny `nftables` allowing only ARP for the gateway pair and TCP/DNS to the VM's host terminator (`10.200.0.1:8443` / `:53`), with `ip_forward=0` and IPv6 disabled. Inside the Guest, `boxe-forwarder --plain` transparently redirects TCP and DNS with zero credentials in Guest RAM. Even if `boxe-runner` dies, the kernel `nftables` rules remain fail-closed.
3. **No cluster/host access:** IMDS, kubelet, Kubernetes API, and other pods/VMs are unreachable from the Guest via the per-VM host fence. On the gateway side, `boxe-egress`'s `NetworkPolicy` blocks egress to `169.254.0.0/16` (IMDS), `127.0.0.0/8`, `0.0.0.0/8`, and any operator-configured `egress.blockedCidrs`, `boxe-extproc` refuses loopback/link-local/unspecified IPs and `localhost` (`ssrf_blocked`) even under wildcard `"*"` policies, and Envoy's admin interface binds only to a Unix domain socket. Zero Kubernetes tokens exist inside the Guest or Anchor Pod.
4. **Unforgeable channel-bound Sandbox identity:** `boxe-egress` requires `boxe-runner`'s component mTLS certificate (`spiffe://<trust-domain>/ns/boxe-system/sa/boxe-runner`) plus a node-bound `TokenReview` (`audience: boxe-egress`), verifies the live runner Pod and Anchor Pod, and enforces a node-authorizer check (`anchorPod.Spec.NodeName == runnerNode`, refusing cross-node impersonation with `403 node_mismatch`). Every restore and resume gets a fresh `instance_uid` stamped on decision events.
5. **Credentials stay out of the Guest:** Secrets live only in Credential Providers and `boxe-egress` memory, injected only on route-allowed requests carrying the target header (`TRACE`/`CONNECT` excluded), with `k8s` grants default-deny and `aws` roles scoped to Sandbox SPIFFE IDs.
6. **Destination integrity:** `boxe-egress` dials the policed hostname directly (never the Guest's IP), enforces `Host == SNI`, denies ambiguous paths (`..`, encoded `/`), and pins Credential Providers by `boxe-system` service account SPIFFE ID.
7. **Inbound isolation & confined image unpack:** No pod-to-pod or inbound network path reaches Firecracker Guests; interactive access goes through Kubernetes `pods/exec` -> Anchor Pod `guest-exec` -> `AF_VSOCK`. Untrusted OCI images are unpacked (`umoci` + `mkfs.ext4`) inside a throwaway network-less jailed builder microVM before being attached to a Guest.
8. **Admin-controlled policy selection & snapshot integrity:** Policies select on class labels (`boxe.ai/class`, class `labels`) and derived `boxe.ai/sandbox`; Sandbox creators cannot set labels and need RBAC `use` on the `SandboxClass`, and nobody but `boxe-controller` can add or change a `boxe.ai/` label on a Sandbox pod. Restoring a `SandboxSnapshot` requires an unchanged `SandboxClass` UID and generation (`ClassChanged`), and `boxe-runner-snapshot-status` restricts `boxe-runner` to status-only updates for snapshots on its own node.
9. **Fail closed:** Unknown/stale API views, policies with fields the component does not know, or unreachable ext_procs/providers all deny.

## Threats, mitigations, and tests

Security properties are verified end to end from inside jailed Firecracker Guests on `boxe-fc-dev` (`hack/fc-dev/slice1-gate1.sh`, `slice1-anchor-e2e.sh`, `slice2-gate1.sh`, `slice34-e2e.sh`, plus the `fc-spike` Days 1–5 suite). Core threat-matrix invariants are also validated with their mitigation disabled by `make threat-mutations` (part of `make check` and CI), which fails unless the guarding test fails without it.

| Threat | Mitigation | Verification |
|---|---|---|
| Escape the sandbox | Jailed Firecracker microVM (`pivot_root`, non-root `uid`/`gid`, seccomp level 2, systemd cgroup v2 `MemoryMax`), strictly unprivileged Anchor Pod (`boxe-sandbox-pod`) | `slice1-gate1.sh`, `slice1-anchor-e2e.sh`, `TestSandboxPodPolicy` (`pod-unprivileged` mutation) |
| Bypass gateway egress | Per-VM host `netns`/`nftables` fence (`10.200.0.1:8443` and `:53` only; `ip_forward=0`; IPv6/ICMP/spoofed IP/MAC dropped) | `fc-spike` Day 4 (11/11 negative drops), `slice2-gate1.sh` |
| Reach IMDS, kubelet, API, other pods/VMs | Host `netns`/`nftables` fence drops all other egress; zero Kubernetes tokens in Guest or Anchor Pod | `slice2-gate1.sh`, `TestSandboxPodPolicy` (`pod-token` mutation) |
| Impersonate another Sandbox or cross-node runner forgery | Component mTLS (`boxe-runner-id`) + node-bound `TokenReview` + `anchorPod.Spec.NodeName == runnerNode` (`403 node_mismatch`) + `boxe-sandbox-owner` | `slice2-gate1.sh` (real two-node `403 node_mismatch`), `TestAuthenticateRefusals` (`egress-node-authorizer`, `uid-check`, `source-ip-check` mutations) |
| Steal a credential | External storage/injection, default-deny grants, allowed routes only, zero secret bytes in Guest RAM/disk | `fc-spike` Day 5 (zero leaks), `TestCredentialProvider`, `TestCredentialURIs` |
| Redirect credential to wrong host/provider | Gateway dials policed host; `Host == SNI`; SPIFFE-pinned providers | `TestHostSNI`, `TestProviderPinning` |
| Abuse allowed credential | Method/path routes, strict path canonicality, IAM role `sub` scoping | `TestRoutes`, `TestSigV4`, `TestAWSOIDC` |
| Exfiltrate over DNS | `boxe-egress` `/dns-query` answers only policy-covered names; host fence drops direct external `:53` | `TestDNSRelay`, `fc-spike` Day 4 |
| Malicious OCI image unpack escape | Confined throwaway network-less jailed builder microVM (`umoci` + `mkfs.ext4`) | `runner image-test-hostile` (Slice 1A) |
| Forked clones share entropy or bypass class narrowing | Post-restore vsock `/fixup` (`RNDADDENTROPY`/`RNDRESEEDCRNG`, `boot_id`, `machine-id`, `hostname`, clock, ARP) before terminator opens; `ClassChanged` check on class UID/generation | `slice34-e2e.sh` (3-way fork distinct `boot_id`/`machine-id`/`urandom`, `ClassChanged` refusal) |
| Pause leaves egress open | `boxe-runner` closes the VM's host terminator locally and immediately before pausing vCPUs | `slice34-e2e.sh` |
| Tamper with another node's `SandboxSnapshot` status | `boxe-runner-snapshot-status` CEL policy checks `boxe.ai/node == caller node-name` and immutable controller status fields | `boxe-runner.yaml` CEL policy |
| Exceed `SandboxClass` bounds or skip `use` | Controller validation + `boxe-sandbox-class-use`, `boxe-sandbox-owner`, `boxe-class-label` | `TestClassOwnLabelGuard`, `TestSandboxClassCRDSchema`, `TestSandboxClassUse` |

## Residual risks

Plan around these known limits:

- **Privileged `boxe-runner` DaemonSet on sandbox nodes:** `boxe-runner` holds `/dev/kvm`, host `netns`/`nftables`, D-Bus, and XFS privileges on sandbox nodes. Its Kubernetes RBAC is strictly read-only on `pods` and `sandboxsnapshots` plus node-scoped `sandboxsnapshots/status` (zero `Secret`, `Sandbox`, `SandboxClass`, or `EgressPolicy` access), and `boxe-egress`'s node-authorizer check limits a compromised node to Sandboxes scheduled on that node.
- **Shared userspace PRNG state across snapshot forks:** Post-restore `/fixup` reseeds the Guest Linux kernel CRNG (`RNDADDENTROPY` + `RNDRESEEDCRNG`) and rotates `boot_id`, `machine-id`, and `hostname` before opening egress. Go's `crypto/rand` reads the kernel CRNG, but userspace libraries with their own buffered DRBGs (e.g., OpenSSL, JVM `SecureRandom`) may retain pre-fork state until they reseed. In-Guest `kind` cluster CAs/keys are identical across clones and must be treated strictly as ephemeral private test fixtures, never external trust anchors.
- **Allowed destinations & wildcards:** Any allowed `POST` target can exfiltrate data; `*.example.com` allows single-label DNS tunnelling; routes ignore query strings (`?acl`, `?action=`, GraphQL over GET).
- **Header-reflecting upstreams:** Responses are not inspected/rewritten. Give every credential rule narrow routes that never echo request headers (`boxectl lint` warns `BX306`).
- **Broad `k8s` grants:** A namespace grant without `secretSelector` exposes every Secret in that namespace. Use `secretSelector` or dedicated secret namespaces.
- **Opaque streams & stale window:** WebSocket frames and `tlsPassthrough` are opaque. Policy narrowings cancel all active streams for that Sandbox in `boxe-egress` immediately (route-only narrowings keep open WebSockets). Stale API views are admitted for up to 30 s before failing closed.
- **Older policy CRD downgrade:** An API server holding an older, pruning policy CRD silently drops newer widening fields (`routes`, `paths`, selectors) on writes; never apply an older CRD ([upgrades](guides/operations.md#upgrades)).
- **CA root re-key & cert-manager Issuers:** Re-keying a compromised CA root has no overlap and requires a maintenance window ([runbook](guides/operations.md#runbook-a-compromised-ca-root)). `boxe-ca-issuer-guard` restricts `Certificate`s and `CertificateRequest`s referencing boxe's CA `Issuer`s in `boxe-system` to boxe's eight expected certificates and cert-manager's controller, though cluster admins able to read CA Secrets or modify admission policies can still sign offline; intermediates carry no `maxPathLen` constraint (cert-manager limitation).
- **Single-node snapshot durability:** `SandboxSnapshot` files live on node-local XFS; node replacement or a Firecracker/Guest-kernel upgrade invalidates (`Incompatible`) or loses (`Lost`) them.
- **Not yet tested end to end:** Real authoritative-DNS tunnelling and live AWS STS `sub` evaluation (tested against Floci).

## What boxe trusts

| Trusted boundary | Why it matters |
|---|---|
| Firecracker (`jailer`, KVM, Guest kernel 6.1) | Provides the microVM isolation boundary and snapshot/restore semantics. |
| Sandbox node kernel, systemd, and `boxe-runner` | Enforces host `netns`/`nftables` fences, cgroup v2 `MemoryMax`/`CPUQuota`, and channel-bound identity for Sandboxes on that node. |
| Envoy & `boxe-extproc` | Authenticates `boxe-runner` mTLS + node-authorizer on `:8443`, serves DNS, terminates TLS, and parses HTTP on `boxe-egress`. |
| Kubernetes API server & authorizer | Enforces CEL admission policies (`boxe-sandbox-pod`, `boxe-runner-snapshot-status`, `boxe-ca-issuer-guard`, etc.), RBAC `use`, and `TokenReview`. |
| Cluster admins (`SandboxClass`, `boxe-system`) | Control class labels, `boxe-install`, CAs, Credential Providers, and k8s namespace grants. |
| Credential Providers | Enforce default-deny authorization before returning secrets. |
