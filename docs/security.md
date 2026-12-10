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

1. **VM boundary:** Every Sandbox runs under an allowed Kata `RuntimeClass` on a dedicated tainted node; admission, `boxe-egress`, and `boxe-identity` reject non-Kata pods, default service-account tokens, `podCertificate` volumes, host namespaces/`hostPath`, and non-exec probes.
2. **Mandatory gateway egress:** Cilium `boxe-fence` (guarded by four CEL admission policies) allows Sandbox pods to send only TCP `:8443` to `boxe-egress` and drops all other egress (UDP, ICMP, IPv6, other ports/destinations). Inside the VM, `boxe-forwarder` (untrusted convenience sidecar with `NET_ADMIN`, never `privileged`) redirects Guest TCP and DNS to `boxe-egress:8443`.
3. **No cluster/host access:** IMDS, kubelet, Kubernetes API, and other pods are unreachable from the Guest via `boxe-fence`. On the gateway side, `boxe-egress`'s `NetworkPolicy` blocks egress to `169.254.0.0/16` (IMDS), `127.0.0.0/8`, `0.0.0.0/8`, and any operator-configured `egress.blockedCidrs` (with a conditional `CiliumNetworkPolicy` shim allowing `kube-apiserver` when Cilium is installed), `boxe-extproc` refuses loopback/link-local/unspecified IPs and `localhost` (`ssrf_blocked`) even under wildcard `"*"` policies, and Envoy's admin interface binds only to a Unix domain socket. The only token mounted in the pod is a projected ServiceAccount token scoped strictly to `audience: boxe-egress` (`expirationSeconds <= 3600`), which the Kubernetes API server rejects.
4. **Unforgeable Sandbox identity:** `boxe-egress` authenticates every `CONNECT` and `/dns-query` via Kubernetes `TokenReview` (`audience: boxe-egress`) and verifies live against its watched Pod and Sandbox state that `sourceIP == pod.Status.PodIP`, `pod.UID == token.podUID`, the pod is active, running an allowed Kata `RuntimeClass` outside system namespaces, and bound to a `boxe.ai` Sandbox.
5. **Credentials stay out of the Guest:** Secrets live only in Credential Providers and `boxe-egress` memory, injected only on route-allowed requests carrying the target header (`TRACE`/`CONNECT` excluded), with `k8s` grants default-deny and `aws` roles scoped to Sandbox SPIFFE IDs.
6. **Destination integrity:** `boxe-egress` dials the policed hostname directly (never the Guest's IP), enforces `Host == SNI`, denies ambiguous paths (`..`, encoded `/`), and pins Credential Providers by `boxe-system` service account SPIFFE ID.
7. **Inbound isolation:** No pod-to-pod or inbound network path reaches Sandbox pods (`boxe-fence` denies all ingress; conntrack allows only replies). Interactive access goes through Kubernetes `pods/exec` under RBAC.
8. **Admin-controlled policy selection:** Policies select on class labels (`boxe.ai/class`, class `labels`) and derived `boxe.ai/sandbox`; Sandbox creators cannot set labels and need RBAC `use` on the `SandboxClass`, and nobody but `boxe-controller` can add or change a `boxe.ai/` label on a Sandbox pod.
9. **Fail closed:** Unknown/stale API views, policies with fields the component does not know, or unreachable ext_procs/providers all deny.

## Threats, mitigations, and tests

Every row is proven from inside a Kata Guest on kind in [`test/e2e/`](../test/e2e/) (positive and negative cases). Core threat-matrix rows are also validated with their mitigation disabled by `make threat-mutations` (part of `make check` and CI), which fails unless the guarding test fails without it.

| Threat | Mitigation | End-to-end test |
|---|---|---|
| Escape the sandbox | Kata VM boundary verified at admission, `boxe-egress`, and `boxe-identity`; dedicated nodes | `TestThreatMatrix/escape-the-sandbox`, `TestSandboxPodAdmission/refused-runc` |
| Bypass gateway egress | Admission-guarded Cilium `boxe-fence` (TCP `:8443` to `boxe-egress` only) | `TestThreatMatrix/reach-the-network-without-the-gateway`, `TestFenceThreatMatrix`, `TestEgressConfinement/4-confinement-with-the-real-gateway` |
| Reach IMDS, kubelet, API, other pods | `boxe-fence` denies all other egress; no Kubernetes-API-valid token (`audience: boxe-egress` only) | `TestThreatMatrix/reach-metadata-kubelet-kubernetes-api-other-pods`, `TestSandboxPodAdmission/refused-token` |
| Impersonate another Sandbox | `TokenReview` + `sourceIP == pod.Status.PodIP` + live Pod/Sandbox UID checks + `boxe-sandbox-owner` | `TestEgressGateway`, `TestSandboxPodAdmission/refused-pod-owned-by-a-podless-sandbox`, `TestEgressConfinement/5-no-certificate-key-or-token-in-the-guest` |
| Steal a credential | External storage/injection, default-deny grants, allowed routes only | `TestCredentialExfiltration/3-the-real-secret-cannot-be-obtained` (scans Guest FS, env, RAM, logs, metrics), `TestCredentialURIs` |
| Redirect credential to wrong host/provider | Gateway dials policed host; `Host == SNI`; SPIFFE-pinned providers | `TestEgressGateway/upstream dialled by hostname`, `TestCredentialExfiltration/3-the-real-secret-cannot-be-obtained`, `TestCredentialURIs`, `TestProviderPinning` |
| Abuse allowed credential | Method/path routes, strict path canonicality, IAM role `sub` scoping | `TestRoutes`, `TestCredentialExfiltration/2-read-only-git-host`, `TestSigV4` |
| Exfiltrate over DNS | `boxe-egress` `/dns-query` answers only policy-covered names; `boxe-fence` drops direct UDP/TCP `:53` | `TestDNSRelay/guest`, `TestDNSRelay/nested-docker` |
| Direct pod-to-pod / Sandbox-to-Sandbox | `boxe-fence` denies all pod-to-pod egress and all ingress | `TestSandboxIsolation/no-direct-path-between-sandboxes-or-to-nodes`, `TestFenceThreatMatrix/inbound-confinement` |
| Cross-namespace secrets or IAM roles | `k8s` namespace policy checked pre-read; AWS `sub` trust policy | `TestCredentialProvider`, `TestCredentialURIs`, `TestAWSOIDC/negative-trust-policy-refuses-a-sandbox-it-does-not-name` |
| Tamper with policy | Token audience is `boxe-egress` only; API unreachable | `TestThreatMatrix/tamper-with-policy` |
| Exceed `SandboxClass` bounds or skip `use` | Controller validation + `boxe-sandbox-class-use`, `boxe-sandbox-owner`, `boxe-class-label` | `TestSandboxClass/out-of-bounds`, `TestSandboxClass/use-grant`, `TestBoxeSandbox` |
| Act from an unowned Pod | Unowned Pods fail `boxe-egress` and `boxe-identity` binding checks | `TestEgressGateway`, `TestSandboxToken/Pod without Sandbox owner` |
| Forge `boxe.ai/class`, a class's own label, or `boxe.ai/sandbox` | `boxe-class-label`, `boxe-sandbox-label`, derived identity binding | `TestSandboxClass/label-guard`, `TestSandboxClass/nonroot`, `TestSandboxLabel` |
| Exceed Guest security level or touch host devices | Fixed renderer securityContext; sandbox-node `privileged_without_host_devices = true` prerequisite | `TestSandboxClass/nonroot`, `nonroot-uid`, `root`, `privileged-docker` |

Fail-closed component outage and API-partition behaviour is proven in `TestFailureModes`.

## Residual risks

Plan around these known limits:

- **In-Guest CPU cap only:** Kata caps processes inside the Guest (`TestSandboxCPULimit`), but on kind QEMU runs outside the pod's CPU cgroup (a Guest kernel takeover is bounded only by vCPU count). No network or credential boundary depends on CPU limits.
- **Allowed destinations & wildcards:** Any allowed `POST` target can exfiltrate data; `*.example.com` allows single-label DNS tunnelling; routes ignore query strings (`?acl`, `?action=`, GraphQL over GET).
- **Header-reflecting upstreams:** Responses are not inspected/rewritten. Give every credential rule narrow routes that never echo request headers (`boxectl lint` warns `BX306`; demonstrated by `TestThreatMatrix/steal-a-credential-reflecting-allowed-route-residual`).
- **Broad `k8s` grants:** A namespace grant without `secretSelector` exposes every Secret in that namespace. Use `secretSelector` or dedicated secret namespaces.
- **Opaque streams & stale window:** WebSocket frames and `tlsPassthrough` are opaque. Policy narrowings cancel all active streams for that Sandbox in `boxe-egress` immediately (route-only narrowings keep open WebSockets). Stale API views are admitted for up to 30 s before failing closed.
- **In-Guest forwarder & projected token:** `boxe-forwarder` runs inside the VM with `NET_ADMIN` (never `privileged`) and holds a 1 h projected ServiceAccount token (`audience: boxe-egress`). A root Guest can kill or bypass `boxe-forwarder` (resulting only in loss of connectivity, since `boxe-fence` drops everything except `boxe-egress:8443`) or read the token; the token cannot authenticate to the Kubernetes API (wrong audience), and presenting it from another pod fails `boxe-egress`'s `sourceIP == pod.Status.PodIP` check.
- **Node prerequisite for `Privileged` classes:** With zero DaemonSets on sandbox nodes, boxe does not probe CRI at runtime for `privileged_without_host_devices = true`; sandbox nodes must be configured with it as an install prerequisite ([Install](install.md#prerequisites)).
- **Older policy CRD downgrade:** An API server holding an older, pruning policy CRD silently drops newer widening fields (`routes`, `paths`, selectors) on writes; never apply an older CRD ([upgrades](guides/operations.md#upgrades)).
- **CA root re-key & cert-manager Issuers:** Re-keying a compromised CA root has no overlap and requires a maintenance window ([runbook](guides/operations.md#runbook-a-compromised-ca-root)). `boxe-ca-issuer-guard` restricts `Certificate`s and `CertificateRequest`s referencing boxe's CA `Issuer`s in `boxe-system` to boxe's seven expected certificates and cert-manager's controller, though cluster admins able to read CA Secrets or modify admission policies can still sign offline; intermediates carry no `maxPathLen` constraint (cert-manager limitation).
- **Not yet tested end to end:** Real authoritative-DNS tunnelling and live AWS STS `sub` evaluation (tested against Floci).

## What boxe trusts

| Trusted boundary | Why it matters |
|---|---|
| Kata Containers, Guest kernel, hypervisor | Provides the VM boundary (`TestThreatMatrix` checks presence, not hypervisor escapes). |
| Node kernel, containerd, Cilium | Enforces `boxe-fence` NetworkPolicy and `privileged_without_host_devices = true` for `Privileged` classes. |
| Envoy & `boxe-extproc` | Authenticates Sandboxes on `:8443`, serves DNS, terminates TLS, and parses HTTP on `boxe-egress`. |
| Kubernetes API server & authorizer | Enforces CEL admission policies, RBAC `use`, and `TokenReview`. |
| Cluster admins (`SandboxClass`, `boxe-system`) | Control class labels, `boxe-install`, CAs, Credential Providers, and k8s namespace grants. |
| Credential Providers | Enforce default-deny authorization before returning secrets. |
