---
title: Security
weight: 4
description: boxe's threat model, guarantees, end-to-end test coverage, residual risks, and trust boundaries.
---

# Security

boxe assumes the Guest inside every Sandbox is hostile and keeps all enforcement outside the VM.

## Threat model

- **Adversary:** Arbitrary code with root inside the microVM (at any security level), able to run Docker, reconfigure Guest networking, spoof packets, and inspect Guest memory/filesystem.
- **Out of scope:** Hostile platform admins, hostile Team members (single organisation; hard multi-tenancy between Teams is not a goal), and attackers who already hold root on a sandbox node.

## Guarantees

1. **VM boundary:** Every Sandbox runs under an allowed Kata `RuntimeClass` on a dedicated tainted node; admission, `boxe-node`, and `boxe-identity` reject non-Kata pods, service-account tokens, `podCertificate` volumes, host namespaces/`hostPath`, and non-exec probes.
2. **Mandatory gateway egress:** Host-veth nftables + Cilium `boxe-fence` route all Guest TCP to the Sandbox Tunnel and port 53 to its DNS relay, dropping other UDP, ICMP, IPv6, and spoofed sources. Unregistered pods have no network.
3. **No cluster/host access:** IMDS, kubelet, Kubernetes API, and other pods are unreachable; Guests hold no Kubernetes credentials.
4. **Unforgeable Sandbox identity:** Identity comes from the host-side arrival interface and a Sandbox Certificate held only by `boxe-node`, with Sandbox/pod UIDs checked live by `boxe-egress` on every connection.
5. **Credentials stay out of the Guest:** Secrets live only in Credential Providers and `boxe-egress` memory, injected only on route-allowed requests carrying the target header (`TRACE`/`CONNECT` excluded), with `k8s` grants default-deny and `aws` roles scoped to Sandbox SPIFFE IDs.
6. **Destination integrity:** `boxe-egress` dials the policed hostname directly (never the Guest's IP), enforces `Host == SNI`, denies ambiguous paths (`..`, encoded `/`), and pins Credential Providers by `boxe-system` service account SPIFFE ID.
7. **Default-deny ingress & isolation:** No pod-to-pod path exists. Inbound traffic enters only through `boxe-ingress` on declared `spec.ports` when an `IngressPolicy` allows the Caller.
8. **Admin-controlled policy selection:** Policies select on class labels (`boxe.dev/class`, class `labels`) and derived `boxe.dev/sandbox`; Sandbox creators cannot set labels and need RBAC `use` on the `SandboxClass`.
9. **Fail closed:** Unknown/stale API views, policies with fields the component does not know, unreachable ext_procs/providers, or unconfirmed `privileged_without_host_devices` all deny.

## Threats, mitigations, and tests

Every row is proven from inside a Kata Guest on kind in [`test/e2e/`](../test/e2e/) (positive and negative cases). For the first 11 rows, each mitigation was also removed once (live or via `hack/threat-mutations.sh`) to verify the test fails without it.

| Threat | Mitigation | End-to-end test |
|---|---|---|
| Escape the sandbox | Kata VM boundary verified at admission, `boxe-node`, and `boxe-identity`; dedicated nodes | `TestThreatMatrix/escape-the-sandbox`, `TestSandboxPodAdmission/refused-runc` |
| Bypass gateway egress | Host-veth nftables + standing drop; admission-guarded Cilium `boxe-fence` | `TestThreatMatrix/reach-the-network-without-the-gateway`, `TestFenceThreatMatrix` (Cilium fence alone), `TestGate/4-p0.4-confinement-with-the-real-gateway`, `TestGateListenerGone` |
| Reach IMDS, kubelet, API, other pods | All TCP routed to gateway; no service-account token | `TestThreatMatrix/reach-metadata-kubelet-kubernetes-api-other-pods`, `TestSandboxPodAdmission/refused-token` |
| Impersonate another Sandbox | Interface-bound identity + external Sandbox Cert + live UID checks + `boxe-sandbox-owner` | `TestTunnel/two-sandboxes-each-present-their-own`, `TestSandboxPodAdmission/refused-pod-owned-by-a-podless-sandbox`, `TestEgressGateway`, `TestGate/5-no-certificate-key-or-token-in-the-guest` |
| Steal a credential | External storage/injection, default-deny grants, allowed routes only | `TestGatePhase2/3-the-real-secret-cannot-be-obtained` (scans Guest FS, env, RAM, logs, metrics), `TestCredentialURIs` |
| Redirect credential to wrong host/provider | Gateway dials policed host; `Host == SNI`; SPIFFE-pinned providers | `TestEgressGateway/upstream dialled by hostname`, `TestGatePhase2/3-the-real-secret-cannot-be-obtained`, `TestCredentialURIs`, `TestProviderPinning` |
| Abuse allowed credential | Method/path routes, strict path canonicality, IAM role `sub` scoping | `TestRoutes`, `TestGatePhase2/2-read-only-git-host`, `TestSigV4` |
| Exfiltrate over DNS | DNS relay answers only policy-covered names | `TestDNSRelay/guest`, `TestDNSRelay/nested-docker` |
| Direct pod-to-pod / Sandbox-to-Sandbox | No pod-to-pod path; default-deny ingress | `TestGatePhase4/no-direct-path-between-sandboxes-or-to-nodes`, `TestSandboxToSandbox` |
| Cross-Team secrets or IAM roles | `k8s` namespace policy checked pre-read; AWS `sub` trust policy | `TestCredentialProvider`, `TestCredentialURIs`, `TestGatePhase3/negative-trust-policy-refuses-a-sandbox-it-does-not-name` |
| Tamper with policy | No k8s credentials; API unreachable | `TestThreatMatrix/tamper-with-policy` |
| Exceed `SandboxClass` bounds or skip `use` | Controller validation + `boxe-sandbox-class-use`, `boxe-backend-writer` | `TestSandboxClass/out-of-bounds`, `TestSandboxClass/use-grant`, `TestBoxeSandbox` |
| Act from unclaimed warm VM | Unclaimed VMs get no identity or egress | `TestNodeAgent/unclaimed-warm-pool-pod-has-no-egress`, `TestSandboxIdentity/unclaimed warm-pool Sandbox`, `TestSandboxToken/unclaimed warm-pool Sandbox` |
| Forge `boxe.dev/class` or `boxe.dev/sandbox` | `boxe-class-label`, `boxe-sandbox-label`, derived identity binding | `TestSandboxClass/label-guard`, `TestSandboxLabel` |
| Exceed Guest security level or touch host devices | Fixed renderer securityContext; CRI check for `privileged_without_host_devices = true` | `TestSandboxClass/nonroot`, `nonroot-uid`, `root`, `privileged-docker` (refusal: unit tests) |
| Schedule before confinement is up | Startup taint `boxe.dev/not-enforcing` | `TestNodeStartupTaint` |
| Node rule tamper, bypass hooks, or cross-device redirects | Owned nftables table (6.9+), exact diff, TCX head + `skb->priority` egress check (6.6+), veth quarantine, source-IP output drop, `SO_BINDTODEVICE` delivery | `TestNodeTamper`, `TestIngressDelivery/misrouted-delivery-stays-on-the-veth`, `internal/enforce` (`TestHeadProgram`, `TestScanBypasses`, `TestToGuestCheck`, `TestOtherTablesTraffic`) |

Fail-closed component outage and API-partition behaviour is proven in `TestFailureModes`.

## Residual risks

Plan around these known limits:

- **In-Guest CPU cap only:** Kata caps processes inside the Guest (`TestSandboxCPULimit`), but on kind QEMU runs outside the pod's CPU cgroup (a Guest kernel takeover is bounded only by vCPU count). No network or credential boundary depends on CPU limits.
- **Allowed destinations & wildcards:** Any allowed `POST` target can exfiltrate data; `*.example.com` allows single-label DNS tunnelling; routes ignore query strings (`?acl`, `?action=`, GraphQL over GET).
- **Header-reflecting upstreams:** Responses are not inspected/rewritten. Give every credential rule narrow routes that never echo request headers (`boxectl lint` warns `BX306`; demonstrated by `TestThreatMatrix/steal-a-credential-reflecting-allowed-route-residual`).
- **Broad `k8s` grants:** A namespace grant without `secretSelector` exposes every Secret in that namespace. Use `secretSelector` or dedicated secret namespaces.
- **Opaque streams & coarse resets:** WebSocket frames and `tlsPassthrough` are opaque. Policy narrowings reset all of a Sandbox's streams (route-only narrowings keep WebSockets). Stale API views are admitted for up to 30 s (tunnels opened in that window reset within 90 s).
- **Host-node & CNI limits (while `boxe-node` runs):**
  - `boxe-node` is privileged and holds 1 h Sandbox Certificates in memory. Between restarts (or on kernels <6.9 with `-table-owner=auto`), `inet boxe` is unowned until rebuilt; `boxe.dev/not-enforcing` is `NoSchedule` (does not evict running Sandboxes).
  - Other nftables tables (raw prerouting `dup`/`TEE`, post-boxe input rewrites, `NF_STOP` queues, forged delivery marks) and `iptables-legacy` require `CAP_NET_ADMIN` on the node and are not inspected.
  - Keep `boxe-node`'s `-port-range` (20000–29999) disjoint from IPVS NodePorts.
  - Bridge CNIs (`cni0`, `docker0`), XDP on pod veths, and ahead-of-head TCX programs cause quarantine. `bpf_redirect_peer`, XDP redirects into a veth, `PACKET_QDISC_BYPASS`, and ARP skip the veth egress hook (Cilium is the supported CNI via `boxe-fence`; `boxe-node` emits `NotAppliedToSandboxes` when its TCX head skips CNI NetworkPolicy programs).
  - After a `boxe-node` restart, quarantined veth release restores only pod host routes from `ifalias`.
- **Same-site ingress CSRF & ports:** All Sandboxes share one `<ingress-domain>` browser site, so `SameSite=Lax` cookies can be sent cross-Sandbox (host-only cookies still prevent reading across hostnames). Apps acting for People should check CSRF tokens or `Origin`. Namespace-wide `IngressPolicy` rules apply to any selected Sandbox that declares those ports.
- **Older policy CRD downgrade:** An API server holding an older, pruning policy CRD silently drops newer widening fields (`routes`, `paths`, selectors) on writes; never apply an older CRD ([upgrades](guides/operations.md#upgrades)).
- **CA root re-key & cert-manager Issuers:** Re-keying a compromised CA root has no overlap and requires a maintenance window ([runbook](guides/operations.md#runbook-a-compromised-ca-root)). Anyone able to create cert-manager `Certificate` objects in `boxe-system` (cluster admins, the same group that can read CA Secrets there) can request certificates from boxe's `Issuer`s; intermediates carry no `maxPathLen` constraint (cert-manager limitation, though `ingress-serving` remains name-constrained).
- **Not yet tested end to end:** Real authoritative-DNS tunnelling, real-browser CSRF, and live AWS STS `sub` evaluation (tested against Floci).

## What boxe trusts

| Trusted boundary | Why it matters |
|---|---|
| Kata Containers, Guest kernel, hypervisor | Provides the VM boundary (`TestThreatMatrix` checks presence, not hypervisor escapes). |
| Node kernel, containerd, CNI | Enforces nftables/BPF/NetworkPolicy and reports `privileged_without_host_devices`. |
| Envoy | Terminates TLS and parses HTTP on both gateways. |
| `boxe-node` | Privileged on sandbox nodes; holds active Sandbox Certificates in memory. |
| Kubernetes API server & authorizer | Enforces CEL admission policies, RBAC `use`, creator stamps, and PodCertificate attestation. |
| `agent-sandbox` controller | Propagates creator stamps and template labels onto pods. |
| Cluster admins (`SandboxClass`, `boxe-system`) | Control class labels, `boxe-install`, CAs, Credential Providers, and k8s namespace grants. |
| Credential Providers | Enforce default-deny authorization before returning secrets. |
