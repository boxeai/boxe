---
title: Security
weight: 4
description: boxe's threat model, the guarantees it makes, the end-to-end test that proves each one from inside a Guest, the residual risks, and what boxe trusts.
---

# Security

boxe assumes the code in a Sandbox is hostile and keeps every enforcement point outside its VM. This page states what that buys you, how each guarantee is tested, and what it does not cover.

## The adversary

The adversary is the Guest: arbitrary code with root inside the microVM, at any security level, possibly steered by prompt injection. It can run Docker, rewrite its own network configuration, spoof packets, and read anything in its own memory and filesystem.

Out of scope: a hostile platform admin, a hostile Team member (Team members are trusted; hard multi-tenancy between Teams is not a goal), and an attacker who is already root on a sandbox node.

## Guarantees

- **The Guest stays in its VM.** Every Sandbox pod runs under a Kata RuntimeClass from the install's `sandboxRuntimeClasses`, on a dedicated tainted node. Admission refuses any Sandbox pod that is not Kata, mounts a service account token, uses a host namespace or `hostPath`, or has a non-exec probe, and `boxe-node` and `boxe-identity` refuse to register or certify such a pod even if it is admitted.
- **Nothing leaves except through the gateway.** On the host end of the pod's interface, every TCP connection goes to the Sandbox's Tunnel and every DNS query to its DNS relay. Other UDP, ICMP, IPv6 and spoofed sources are dropped. A pod `boxe-node` has not registered has no network at all.
- **No metadata service, kubelet, Kubernetes API or other pod.** They are reachable only as TCP destinations, and every TCP connection goes to the Egress Gateway, which has no rule for them. The Guest holds no Kubernetes credentials.
- **A Sandbox cannot be another Sandbox.** Its identity comes from the interface its packets arrive on and from a Sandbox Certificate held by its Tunnel, never by the Guest. The gateway checks the certificate's Sandbox and pod UIDs against the live Sandbox on every connection.
- **Real credentials never enter the Guest.** Credentials exist only in the Egress Gateway and the Credential Providers. The gateway injects one only on a request a rule allowed, for that rule's hosts, and only when the request carries the header to replace. The `k8s` provider serves only Secrets in a namespace an admin granted to the Sandbox's namespace. Nothing is granted by default.
- **Credentials go only where the rule says.** The gateway dials the policed hostname itself, never the address the Guest connected to, and refuses a request whose `Host` differs from the TLS server name. A Credential URI goes only to the provider the install setting `credentialProviders` selects for its host, pinned by the SPIFFE ID of its service account in `boxe-system`.
- **An allowed credential is limited to its routes.** Method and path rules decide each request; a path an upstream could read differently (`..`, an encoded `/`) is denied, not normalised. `TRACE` and `CONNECT` never get a credential. AWS roles are scoped to the Sandbox's SPIFFE ID.
- **DNS reveals only what policy allows.** The DNS relay answers only names some rule of the Sandbox's policies covers.
- **Sandboxes cannot reach each other directly.** There is no pod-to-pod path. One Sandbox reaches another only through both gateways, under a Sandbox Token, and only where the target's `IngressPolicy` allows it. With no `IngressPolicy`, nobody reaches a Sandbox.
- **A creator cannot choose a policy.** Policies select Sandboxes by labels, which come from the SandboxClass, which only admins write. Only `boxe-controller` may set `boxe.dev/class`, and nobody sets `boxe.dev/sandbox`, which boxe derives from the Sandbox's identity. A Sandbox of a class needs the RBAC verb `use` on it in its namespace.
- **Every enforcement path fails closed.** An unknown policy, a stale view of the API, an outdated CRD, a missing schema sentinel, an unreachable decision process or Credential Provider, or a runtime that does not confirm `privileged_without_host_devices`: each denies.

## Threats, mitigations and tests

Each row is shown from inside a Kata Guest on kind by the end-to-end tests under [`test/e2e/`](../test/e2e/), including the negative case. For the eleven rows from "Escape the sandbox" to "Tamper with policy", each mitigation was also removed once, live or by a code mutation (`hack/threat-mutations.sh`), and its test failed. The rows after them have Guest-side tests but no recorded run with the mitigation removed.

| Threat | Mitigation | End-to-end test |
|---|---|---|
| Escape the sandbox | Kata VM boundary, required at admission and again by `boxe-node` and `boxe-identity`; dedicated nodes | `TestThreatMatrix/escape-the-sandbox` (the Guest's kernel, boot ID and memory differ from the node's); `TestSandboxPodAdmission/refused-runc` |
| Reach the network without the gateway | nftables on the host end of the pod's interface; standing drop for unregistered interfaces | `TestThreatMatrix/reach-the-network-without-the-gateway`; `TestGate/4-p0.4-confinement-with-the-real-gateway` (nested Docker, spoofed source, IPv6, an unregistered pod); `TestGateListenerGone` (`boxe-node` deleted) |
| Reach metadata, the kubelet, the Kubernetes API, other pods | All TCP goes to the gateway; no service account token | `TestThreatMatrix/reach-metadata-kubelet-kubernetes-api-other-pods`; `TestSandboxPodAdmission/refused-token` |
| Impersonate another Sandbox | Identity from the arrival interface and a certificate the Guest never holds; UID check on every connection; only agent-sandbox's controller may create a pod owned by a Sandbox (`boxe-sandbox-owner`) | `TestTunnel/two-sandboxes-each-present-their-own`; `TestSandboxPodAdmission/refused-pod-owned-by-a-podless-sandbox` (a pod-writer and a cluster admin are refused); `TestEgressGateway` (a deleted and re-created Sandbox is refused); `TestGate/5-no-certificate-key-or-token-in-the-guest` |
| Steal a credential | Credentials only in the gateway and providers; grant required; injection only on allowed requests | `TestGatePhase2/3-the-real-secret-cannot-be-obtained` (every extraction attempt, then a scan of the Guest's filesystem, environment, memory and VM RAM, and of every log and metric); `TestCredentialURIs/the real secret never reaches the Guest`; `TestCredentialURIs/removing the grant refuses it after a restart`; `TestCredentialURIs/a secretSelector narrows the grant to labelled Secrets` |
| Send a credential to the wrong place | The gateway dials the policed hostname; `Host` must match the server name; URIs go only to the provider `credentialProviders` selects, pinned to its service account's SPIFFE ID | `TestEgressGateway/upstream dialled by hostname`; `TestGatePhase2/3-the-real-secret-cannot-be-obtained/Host, SNI and authority confusion are denied`; `TestCredentialURIs/an unselected provider host is refused: 500`; `TestProviderPinning` (a provider under any service account but the one its entry pins is refused, the shipped selection and a second one) |
| Use an allowed credential beyond intent | Method and path routes; ambiguous paths denied; IAM role scoping | `TestRoutes`; `TestGatePhase2/2-read-only-git-host` (`git push` fails at the gateway, the refs are unchanged); `TestSigV4` (one bucket with static keys; a role whose trust policy does not name the Sandbox gets nothing) |
| Exfiltrate over DNS | The relay answers only covered names | `TestDNSRelay/guest` (every port-53 packet reaches the relay, whatever the address; other names get `NXDOMAIN`); `TestDNSRelay/nested-docker` |
| Reach another Sandbox directly | No pod-to-pod path; ingress default deny | `TestGatePhase4/no-direct-path-between-sandboxes-or-to-nodes` (TCP, UDP and ICMP, same node and across nodes); `TestSandboxToSandbox/with B's ingress rule removed the call is denied, the WebSocket too` |
| Use another Team's secrets or roles | The k8s provider's default-deny namespace policy, checked before any Secret is read; AWS checks the token's `sub` | `TestCredentialProvider/Secret in an ungranted namespace`; `TestCredentialURIs/removing the grant refuses it after a restart`; `TestCredentialURIs/a secretSelector narrows the grant to labelled Secrets`; `TestGatePhase3/negative-trust-policy-refuses-a-sandbox-it-does-not-name` (against the AWS simulator) |
| Tamper with policy | No Kubernetes credentials in the Guest, and the API is unreachable | `TestThreatMatrix/tamper-with-policy` (no token, kubeconfig or token variable; the API server's names do not resolve) |
| Run a Sandbox outside its class's bounds | `boxe-controller` checks image, size, env and ports against the class and makes nothing outside them | `TestSandboxClass/out-of-bounds` |
| Use a class without the `use` grant | `boxe-sandbox-class-use` asks the authorizer as the requesting user, for a Sandbox and for a SandboxPool; only `boxe-controller` may claim from a warm pool it rendered (`boxe-backend-claim`) or write a warm pool on a template it rendered (`boxe-backend-warm-pool`) | `TestSandboxClass/use-grant`; `TestSandboxPool` (a pool without the grant, a direct claim on a pool's warm pool, and a warm pool on a pool's template are refused) |
| Act from a warm VM before it is a Sandbox | A warm VM has no claim, so `boxe-node` gives it no identity and no egress | `TestSandboxPool/warm-vm-has-no-identity` (the class's allowed origin is unreachable until a Sandbox takes the VM) |
| Forge `boxe.dev/class` to be selected by a class's policies | Only `boxe-controller` may set it on a template, only agent-sandbox's controller on a pod | `TestSandboxClass/label-guard` |
| Be selected by a policy written for one other Sandbox (`boxe.dev/sandbox`), by setting the label or by running a claim from that Sandbox's rendered template | Nobody may set the label on a pod or template; boxe derives it from the identity the binding gives, which is the claim's own name; only `boxe-controller` may write a warm pool on a rendered template (`boxe-backend-warm-pool`) | `TestSandboxLabel` |
| Get more than the security level allows | The renderer sets UID, capabilities and seccomp per level; the node's rules are the same at every level | `TestSandboxClass/nonroot` (UID 1000, no capabilities, cannot mount, no token); `TestSandboxClass/nonroot-uid`; `TestSandboxClass/root` |
| A privileged container reaches the node's devices | `boxe-node` registers a privileged pod only if the runtime reports `privileged_without_host_devices = true` | `TestSandboxClass/privileged-docker` (Docker runs in the Guest on a runtime that reports it); the refusal is shown by unit tests only |
| A Sandbox scheduled before the node can confine it | Startup taint `boxe.dev/not-enforcing`, removed only once rules are in place | `TestNodeStartupTaint` |
| Weaken the node's rules from the node (a process with `CAP_NET_ADMIN`, a tool, a mistake) | `boxe-node` owns its table, so nobody else can change or delete it; a table changed while `boxe-node` was away, or built unowned, is compared rule by rule with what `boxe-node` builds and rebuilt, the node tainted meanwhile | `TestNodeTamper/live-tamper-refused`; `TestNodeTamper/agent-off-tamper-rebuilt` (a drop replaced by an accept with the same comment and rule count, the table set dormant); `TestNodeTamper/unowned-live-tamper-repaired`; `TestNodeStartupTaint/deleting-the-table-is-refused` |
| Skip the node's rules with a hook that acts before them (XDP, tc, TCX, a bridge or macvlan, an nftables netdev chain) | `boxe-node` scans every pod veth for them and sets a veth that has one down until it is gone, with the node tainted | `TestNodeTamper/bypass-quarantined` (a tc `clsact` qdisc on the Guest's veth: the Guest reaches nothing until it is removed); each hook is detected in `internal/enforce` `TestScanBypasses` |

The fail-closed behaviour of each component when it is down, restarted or cut off from the API is shown by `TestFailureModes`.

## Residual risks

These are not mitigated. Plan around them.

- **Allowed destinations are exfiltration channels.** A Guest allowed to `POST` to an API can send any data there. Routes narrow this; they do not remove it.
- **Wildcard host rules allow DNS tunnelling** to that domain's name servers: the relay forwards any one label under `*.example.com`.
- **A namespace-policy grant without a `secretSelector` covers every Secret of the granted namespace.** Any policy of the grantee may name any of them, including Secrets created there for another purpose. Narrow it with a `secretSelector`, or keep credentials for Sandboxes in namespaces of their own, and grant only those.
- **An upstream that echoes request headers shows the injected credential to the Guest.** Responses are not rewritten. `TRACE` and `CONNECT` never get a credential, but any route whose response reflects request headers does. Give every credential rule routes, and allow only routes whose responses do not reflect headers. `boxectl lint` warns about a credential rule with no routes. `TestThreatMatrix/steal-a-credential-reflecting-allowed-route-residual` shows the risk.
- **Routes do not see the query string.** Operations that differ only in the query (`?action=`, S3 `?acl` or `?delete`, GraphQL over GET) cannot be allowed one without the other.
- **WebSocket frames and passthrough TLS are opaque.** After an allowed WebSocket handshake, frames are not decided. A `tlsPassthrough` host is allowed by server name only, with no inspection and no injection.
- **A narrowed policy cuts held streams coarsely, and not always.** A narrowing resets all of the Sandbox's streams, not only the affected ones. A WebSocket survives a narrowing that changes only routes. Streams survive while `boxe-node` is stale.
- **`boxe-node` answers from a stale view for up to 30 seconds** after it loses the API. Longer than that, DNS stops for every Sandbox on the node. The gateways decide on a stale view for at most 30 seconds too, then refuse every new decision; a Tunnel opened in that window to a host the policy has since dropped is reset within 90 seconds.
- **`boxe-node` is privileged and trusted with every Sandbox on its node.** It holds their Sandbox Certificates (valid one hour) in memory, but no stored secret. Root on a sandbox node can read those certificates, and can stop `boxe-node` and then change the confinement rules. While `boxe-node` runs it owns its nftables table (kernel 6.9 and later), so no other process can change it; whatever changes the table while `boxe-node` is away is found and rebuilt when it returns, with the node tainted meanwhile.
- **The node's rules can be changed while `boxe-node` is away.** Between a `boxe-node`'s exit and the next one's start (a restart or upgrade), and always on kernels before 6.9 under `-table-owner=auto`, the table is unowned and any process with `CAP_NET_ADMIN` can change it. `boxe-node` rebuilds it when it starts, or within seconds when it runs unowned. Use `node.tableOwner: require` to keep nodes with older kernels tainted. The taint is `NoSchedule`: Sandboxes already running on a node are not evicted while it is tainted.
- **Other tables and routing are not checked.** No other table can undo a drop in `inet boxe`, but a chain at an earlier priority can redirect a Sandbox's connection elsewhere (the forward drop then stops it), mark packets towards a Sandbox with the ingress-delivery mark, or mark connections untracked (then they fail). Policy routing and routes are not compared either. `boxe-node` checks other tables only for device hooks on pod interfaces.
- **Some bypasses are found late or not at all.** A TCX program on a pod veth is found by the 2-second check, not at once. An upper device (macvlan, VLAN) created on a pod veth and moved into another network namespace is not seen from the node's namespace. Both need root on the node.
- **CNIs that hook pod veths are not supported on sandbox nodes.** A tc, TCX or XDP program on a pod's veth (the AWS VPC CNI's network policy agent, Cilium) gets the veth quarantined: boxe cannot tell a program that passes packets on from one that redirects them.
- **The ingress domain is one browser site.** A page served by Sandbox A can make a person's browser send a request carrying their session cookie for Sandbox B to B. Registering the ingress domain as a public suffix would make each hostname its own site; boxe does not do that. Applications that act on a person's behalf should check a CSRF token or the `Origin` header, and Sandboxes whose creators must be protected from each other's pages should not share an ingress domain. Host-only cookies do keep a cookie for A's hostname from being sent to or accepted by B (`TestPeople/a cookie for A's hostname is not sent to or accepted for B's`).
- **A Sandbox's creator chooses its ports.** A namespace-wide `IngressPolicy` opens its ports on every Sandbox it selects that declared them. Narrow the selector to keep a port closed on others.
- **Not tested end to end:** DNS tunnelling through a real authoritative server, request forgery in a real browser, and AWS's own `sub` check (tested against a simulator only).

## What boxe trusts

| Trusted | Why it matters |
|---|---|
| Kata Containers, the Guest kernel and the hypervisor | The VM boundary. An escape is outside what boxe can test; `TestThreatMatrix/escape-the-sandbox` shows only that the boundary is present |
| The node's kernel, containerd and the CNI | nftables enforcement, the CRI's report of `privileged_without_host_devices`, and a veth per pod |
| Envoy | Terminates TLS and carries every request in both gateways |
| `boxe-node` | Privileged on each sandbox node, holds that node's Sandbox Certificates |
| The Kubernetes API server and its authorizer | Admission policies, RBAC (`use` on classes), the creator stamp, PodCertificate attestation |
| agent-sandbox's controller | Copies a claim's creator stamp and a template's labels onto the pod |
| SandboxClass authors (platform admins) | A class's labels decide which policies select its Sandboxes, and its level what the Guest may do to itself |
| Writers of SandboxTemplates, SandboxWarmPools and agent-sandbox Sandboxes | The escape hatch chooses labels other than `boxe.dev/class` and `boxe.dev/sandbox` freely, and so policies; a warm pool may name a template `boxe-controller` rendered, and so gets its class's labels. Keep it to admins. It still cannot choose the VM, a token, probes, host namespaces or `hostPath`: admission refuses those |
| Whoever can edit `boxe-system` | The install settings, every CA and key |
| Whoever can write `boxe-install` and the namespace-policy ConfigMap in `boxe-system` (cluster admins: no boxe component may write ConfigMaps) | Which service each Credential URI host reaches, and which namespaces' Secrets each namespace's Sandboxes may read |
| Credential Providers | Each decides, by its own default-deny policy, who gets its credentials |
