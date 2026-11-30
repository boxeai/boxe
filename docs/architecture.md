# boxe architecture (proposal)

Status: proposal, 2026-11-28, under implementation. Wire formats between components are defined in [`docs/contracts/`](contracts/README.md), which take precedence over this document for field-level detail. Terms in capitals (Sandbox, Guest, Tunnel, Egress Gateway and so on) are defined in [`GLOSSARY.md`](../GLOSSARY.md).

## 1. What boxe is

boxe runs untrusted agent workloads in microVMs on Kubernetes. A Guest can have real root, run Docker and build images (its class's security level, section 9), and can run any agent harness. Everything it sends out is authenticated, policed and credentialed from outside the VM, and real credentials never enter it.

It combines three existing designs:

| Taken from | What |
|---|---|
| [kubernetes-sigs/agent-sandbox](https://github.com/kubernetes-sigs/agent-sandbox) | Sandbox lifecycle: claims, templates, warm pools, persistent storage. Used unmodified, as a backend: boxe's own `Sandbox` and `SandboxClass` are what users and platforms write, and `boxe-controller` renders the agent-sandbox objects from them (section 9). |
| [Kata Containers](https://github.com/kata-containers/kata-containers) | The microVM, as a normal Kubernetes RuntimeClass. Used unmodified. |
| [Agent Substrate](https://github.com/agent-substrate/substrate) | The security model: identity held outside the sandbox, a node-side tunnel, a shared gateway that authenticates by certificate, MITM with credential injection. Reimplemented without the scale machinery. |

It adds what none of them has together: method and path rules (from [ate-gress](https://github.com/ate-tooling/ate-gress)), AWS SigV4 re-signing with per-Sandbox IAM roles, per-Sandbox ingress authorization, and authenticated sandbox-to-sandbox calls.

### Requirements

- Developed and tested on a local kind cluster. EKS 1.37+ (Intel instance types with nested virtualisation, or bare metal) is the eventual production target and is not needed until later (section 12).
- No dependence on a policy-enforcing CNI or a service mesh. Confinement must hold with any CNI that gives each pod a veth whose host end is in the node's root network namespace, which includes kind's default CNI and the AWS VPC CNI.
- The Guest is fully hostile at all times. Nothing inside the VM is an enforcement point.
- One organisation, with Teams (namespaces) as the unit of policy and secret ownership. Team members are trusted; hard multi-tenancy is a non-goal.
- Tens to low hundreds of concurrent Sandboxes. Cold starts of a few seconds are acceptable.
- Shared gateways, not a proxy per Sandbox.

### Non-goals in v1

RAM snapshot and restore, reuse of a VM across Sandboxes, raw TCP and UDP egress, protocol-aware rules (MCP, GraphQL), per-program rules, GPU passthrough, IPv6.

## 2. Components

```
                    ┌──────────────────────── control plane nodes ────────────────────────┐
                    │  agent-sandbox controller      boxe-identity      boxe-controller   │
                    │  podcert signer                credential providers (k8s, aws)      │
                    └──────────────────────────────────────────────────────────────────────┘
   Callers                                                                      Internet / AWS
      │                                                                               ▲
      ▼                                                                               │
┌─────────────┐                                                               ┌──────────────┐
│ boxe-ingress│  Envoy + ext_proc                          Envoy + ext_proc   │ boxe-egress  │
└──────┬──────┘                                            + cert minter      └──────▲───────┘
       │ mTLS                                                                        │ mTLS CONNECT,
       │                                                                             │ Sandbox Certificate
┌──────▼──────────────────────── sandbox node (dedicated, tainted) ──────────────────┴───────┐
│  boxe-node (DaemonSet, root network namespace)                                              │
│    nftables per Sandbox interface · Tunnel per Sandbox · DNS relay · ingress delivery       │
│         ▲ host end of the pod's veth                                                        │
│  ┌──────┴───────────────── Kata pod ─────────────────┐                                      │
│  │  microVM (Cloud Hypervisor)                        │                                     │
│  │    Guest: root, dockerd, harness, anything         │                                     │
│  └────────────────────────────────────────────────────┘                                     │
└─────────────────────────────────────────────────────────────────────────────────────────────┘
```

| Component | Kind | Role |
|---|---|---|
| `boxe-node` | DaemonSet on sandbox nodes, privileged, host network | Programs nftables on each Sandbox's host-side interface. Runs the Tunnel and DNS relay for each Sandbox. Delivers ingress to Sandbox ports. Holds Sandbox Certificates in memory. |
| `boxe-egress` | Deployment, 2+ replicas | Envoy, `boxe-extproc` (decision engine, the xDS server that pushes each policy's server-name table into Envoy's listener matcher, and the reader of Envoy's per-connection log file, from which it writes the decision events for verdicts Envoy makes alone and resumes after a restart without losing any), and `boxe-certminter` (MITM leaf certificates over SDS). Stock Envoy, no dynamic module (P0.6, P1.9). Authenticates each connection, applies the Egress Policy, terminates TLS, injects credentials, re-signs SigV4. |
| `boxe-ingress` | Deployment, 2+ replicas | Envoy and the same `ext_proc` binary in ingress mode. Authenticates Callers, applies Ingress Rules, forwards to `boxe-node`. |
| `boxe-identity` | Deployment | Mints Sandbox Certificates and Sandbox Tokens. Serves the OIDC discovery document and JWKS. Holds the signing keys. |
| `boxe-controller` | Deployment | Validates policies and writes their status. Renders each boxe `Sandbox`'s `SandboxClass` into an agent-sandbox `SandboxTemplate` and an empty `SandboxWarmPool`, reconciles the Sandbox into a same-named `SandboxClaim` it owns, and writes the Sandbox's status (P8.1, P8.4). Writes each `SandboxClass`'s `Accepted` condition. (The creator stamp is applied by admission policies in the API server; this controller only copies a boxe Sandbox's stamp onto its claim, D105.) Publishes trust bundles. |
| Credential Providers | Deployments | `k8s`: reads Kubernetes Secrets. `aws`: exchanges a Sandbox Token for temporary role credentials. Only providers touch secret stores. |
| podcert signer | Deployment | Signs component certificates through the Kubernetes PodCertificate API. Forked from Substrate's `podcertcontroller`. |
| `boxectl` | CLI | Tests, explains and lints policy files offline, using the gateway's own decision code. Grown from `ategressctl`. Its `sandbox` commands create, inspect and delete Sandboxes on the user's own kubeconfig (ADR 0005, ADR 0008). |

Everything is Go except the Envoy binaries.

Component identities come from the Kubernetes PodCertificate API (`certificates.k8s.io/v1`, GA in 1.37). Sandboxes are never given a `podCertificate` volume, because that would put a private key in the Guest, and the signer refuses any pod owned by a Sandbox. Each component certificate carries a pod identity extension naming the pod and its node, attested by the API server, which is how `boxe-identity` knows which node a `boxe-node` caller runs on. The gateways and control plane run on nodes separate from sandbox nodes.

## 3. Identity

There are two tiers, as in Substrate.

**Component identity.** Every boxe component gets an X.509 certificate from the Kubernetes PodCertificate API, signed by the podcert signer, with a SPIFFE ID of the form `spiffe://<trust-domain>/ns/<ns>/sa/<service-account>`. The kubelet requests it and the API server attests it. All component-to-component traffic is mTLS with these. This is why the floor is Kubernetes 1.37: EKS exposes no feature gates, and 1.37 serves PodCertificateRequest and ClusterTrustBundle by default.

**Sandbox identity.** A Sandbox is named `spiffe://<trust-domain>/ns/<namespace>/sandbox/<claim name>`, after the `SandboxClaim` that owns it, which for a boxe `Sandbox` has the boxe Sandbox's name (section 9). A Sandbox created directly without a claim (admin-only) is `spiffe://<trust-domain>/ns/<namespace>/direct/<Sandbox name>`, so it can never collide with a claim of the same name. A re-created claim with the same name deliberately gets the same SPIFFE ID, so IAM trust policies and audit follow the name. agent-sandbox gives warm-pool Sandboxes generated names (`coding-dcxp8`), which nobody would recognise in an IAM trust policy or an audit log. The Sandbox's UID goes in the certificate extension, so a re-created claim with the same name is a different identity. The trust domain is set per install.

Issuing a Sandbox Certificate:

1. `boxe-node` sees a claimed Sandbox whose pod runs on its node and generates a key pair for it.
2. It sends a signing request to `boxe-identity` over mTLS.
3. `boxe-identity` checks that the caller is `boxe-node`, that the caller's node is the node the Sandbox's pod is scheduled on, that the pod's unique ID matches, and that the pod is bound to a Sandbox that has an identity: claimed, or created directly without a claim (`docs/contracts/sandbox-binding.md`). It learns the caller's node from the pod identity extension in `boxe-node`'s own component certificate. It ignores everything in the request except the public key.
4. It returns a certificate valid for one hour, carrying the SPIFFE ID plus an extension with the namespace, Sandbox name and unique ID, pod unique ID, and claim name and unique ID (`docs/contracts/sandbox-certificate.md`).

`boxe-node` renews at 90% of lifetime. If renewal is refused, egress for that Sandbox stops.

Rules that hold everywhere:

- The identity belongs to the Sandbox object, not to the pod or VM. A restarted or (later) restored Sandbox is the same identity with a fresh certificate.
- The private key and certificate never enter the Guest. Neither do Sandbox Tokens.
- **The Egress Gateway checks the Sandbox's unique ID and pod unique ID from the certificate against the live Sandbox on every connection.** Substrate documents this check but does not implement it, so a stale certificate stays usable for up to an hour after an actor moves. boxe treats the check as mandatory.
- An unclaimed warm-pool VM has no identity and no egress. It gains both when a claim binds it to a named Sandbox.

**Sandbox Tokens.** `boxe-identity` also mints short-lived JWTs (5 to 60 minutes, RS256 with a `kid`) with `sub` set to the Sandbox's SPIFFE ID, a claim with the Sandbox's UIDs, and an audience chosen by the policy rule that asks for one. Only the Egress Gateway and the AWS Credential Provider (`boxe-credprovider-aws`) may request them, naming the Sandbox by UID, so a re-created Sandbox is refused (`docs/contracts/sandbox-token.md`, P3.1). Signing keys rotate with add, activate and retire; locally the issuer is `https://boxe-identity-issuer.boxe-system.svc`, served by `boxe-identity` on its own port with its own serving CA (signer `boxe.dev/token-issuer`). The issuer's discovery document and JWKS are published at a public HTTPS URL (an S3 bucket behind CloudFront), which is what lets AWS and other parties verify them.

## 4. Confinement on the node

Kata's default networking mirrors packets between the pod's `eth0` and the VM's TAP device with tc. That bypasses netfilter inside the pod's network namespace, and every container in a Kata pod runs inside the VM, so neither rules in the pod namespace nor a sidecar can enforce anything. The host end of the pod's veth, in the node's root network namespace, is the one place the Guest cannot reach and the mirroring does not bypass. boxe enforces there. See [ADR 0001](adr/0001-enforce-on-the-node-with-stock-kata.md).

For each Sandbox, `boxe-node` installs nftables rules keyed on that Sandbox's host-side interface:

| Traffic arriving from the Sandbox's interface | Action |
|---|---|
| Source address is not the pod's IP | Drop |
| TCP, any destination | Redirect to this Sandbox's Tunnel listener (original destination preserved) |
| UDP or TCP port 53 | Redirect to this Sandbox's DNS relay listener |
| Everything else (other UDP, ICMP, IPv6) | Drop |

| Traffic going to the Sandbox's interface | Action |
|---|---|
| From `boxe-node`'s own ingress delivery socket | Accept |
| Replies to redirected connections | Accept |
| Everything else, including other pods and forwarded traffic | Drop |

A standing rule on sandbox nodes drops all traffic from any pod interface that `boxe-node` has not registered, so there is no window between a pod starting and its rules being installed. System pods on those nodes are registered as exempt by namespace. The node's own uplink interfaces are named explicitly: on kind the uplink is itself a veth, so "every veth is a pod" does not hold. Rule changes are applied as one nft transaction and checked against the node's own connectivity, because a wrong rule cuts the kubelet off and takes down every pod on the node, not one Sandbox (P0.4).

Consequences:

- The Sandbox is identified by the interface its packets arrive on, which the Guest cannot forge. Source IP is checked but never trusted for identity.
- The instance metadata service, the kubelet, the Kubernetes API and other pods are all unreachable: every TCP connection goes to the gateway, which has no rule for them.
- Docker containers nested in the Guest reach the network through the Guest's own interface, so they are confined identically.
- Kubernetes NetworkPolicy is not relied on for any of this. The templates `boxe-controller` renders set agent-sandbox's `networkPolicyManagement: Unmanaged`, and a hand-written template should too.
- The kubelet cannot open connections into a Sandbox, so Sandbox pods may only use exec probes. The `boxe-sandbox-pod` admission policy enforces it on every pod that is, or claims to be, a Sandbox's: an allowed RuntimeClass (`sandboxRuntimeClasses` in `boxe-install`, default `kata-qemu`), `automountServiceAccountToken: false` and no projected token or pod-certificate volume, exec-only probes and exec or sleep hooks, and no host namespaces or hostPath. boxe-node also refuses to register, and boxe-identity to certify, a Sandbox pod off the allowed RuntimeClasses (P5.10). The policy does not police the namespaces `kube-system` and `boxe-system` (Q212): it reads its parameter from `boxe-install` and denies when it is missing, so a missing `boxe-install` blocks all pod creation everywhere else in the cluster, while the cluster's own pods and boxe's components, which restore it, still start. In exchange no Sandbox runs in either namespace: boxe-node never registers, and boxe-identity never certifies (`SANDBOX_IN_SYSTEM_NAMESPACE`), a Sandbox pod there (`docs/decisions/P5.10.md`). The pods `boxe-controller` renders from a `SandboxClass` meet these rules by construction, and the policy still checks them: the renderer is not trusted to be right (P8.4).
- A privileged Sandbox pod (any container with `privileged: true`, from a class at level `Privileged` or a hand-written template) is registered only when the node's CRI runtime reports `privileged_without_host_devices = true` for the handler of the pod's RuntimeClass (section 9). Otherwise `boxe-node` leaves it unregistered, so the standing drop applies and it gets no Tunnel or certificate (P8.4, *provisional*).
- An unclaimed warm-pool pod is not registered, so the standing drop leaves it with no egress; it is registered, in place, when the `agents.x-k8s.io/claim-uid` label appears on it.
- Deleting `boxe-node` leaves its rules enforcing; uninstalling removes table `inet boxe` from each node explicitly.
- The listener port range is closed to every non-Sandbox interface (the node itself, other pods, other nodes); a Sandbox reaches only its own listeners, and only by redirection (P1.6b).
- Sandbox nodes join with the taint `boxe.dev/not-enforcing:NoSchedule`. `boxe-node` removes it only after its first successful apply and health check, re-checks the table every 2 seconds, and puts the taint back if the table ever goes missing or changes shape. A ValidatingAdmissionPolicy limits `boxe-node` to that one taint on its own node. This makes enforcement on a new node depend on `boxe-podcert`: without its component certificate `boxe-node` cannot start, and the node stays tainted (fails closed). Together this means no Sandbox runs on a node before its standing drop exists, and a failed first install affects a node with no Sandboxes (Q38, P1.6b).

`boxe-node` finds a Sandbox's host-side interface generically (from the pod's network namespace and interface index), not from any one CNI's naming. It asks the CRI for that namespace through the mounted directory `/run/containerd`, not a mount of the socket file, so that a containerd restart after `boxe-node` started (kata-deploy restarts it at boot) does not leave it holding a deleted socket and every Sandbox on the node behind the standing drop (P5.2 finding 3, P5.11). After a reboot nothing re-taints the node before pods restart; the order of `boxe-node`'s first rule set and a Sandbox's first packet is not guaranteed by the taint, and the standing drop is what holds until registration.

Node requirements: dedicated tainted nodes. On EKS additionally: the VPC CNI without security groups for pods (that mode uses different interface plumbing) and IMDS hop limit 1 as a second layer.

This is the least proven part of the design. It has to coexist with the CNI's and kube-proxy's own rules. It is prototyped first on kind and checked again on EKS before production (section 12).

## 5. Egress

### Path

1. **DNS.** nftables sends every port-53 packet from the Sandbox to its relay, whatever the Guest's resolver configuration says, including Docker's embedded DNS in nested containers. The relay answers only for names that some rule in the Sandbox's Egress Policy covers, by forwarding to the cluster resolvers, and returns NXDOMAIN (root SOA, TTL 0) for the rest, so search-list expansion keeps working and no denial is cached past a policy change. When the policy cannot be determined it returns SERVFAIL, for every name; that includes the time `boxe-node` cannot prove its view of the API fresh (D98, below). Every decision, allowed or denied, is logged (P1.8).
2. **Tunnel.** The Guest opens a TCP connection. nftables redirects it to the Sandbox's Tunnel, which opens an mTLS HTTP/2 CONNECT to `boxe-egress`, presenting the Sandbox Certificate, with the original IP and port as the target. One tunnel stream per Guest connection.
3. **Authenticate.** The gateway verifies the certificate chain and the unique IDs, and refuses a Sandbox with no Egress Policy.
4. **Classify.** The gateway reads the first bytes inside the tunnel:
   - TLS with a server name covered by an `https` rule: terminate TLS with a leaf certificate minted for that name (15-minute lifetime), then decide each request.
   - TLS with a server name covered by a `tlsPassthrough` rule: connect and copy bytes. No inspection, no credentials.
   - Cleartext HTTP covered by an `http` rule: decide each request.
   - Anything else, including TLS with no server name: close.
5. **Decide each request.** Host, port, method and path are matched against the policy. Paths an upstream could read differently from the matcher (encoded slashes, dot segments, empty segments, non-ASCII) are denied, not normalised. This is ate-gress's rule and its code.
6. **Inject.** If the matched rule has an effect, the gateway obtains the credential and applies it (section 6).
7. **Connect upstream.** The gateway resolves and dials the policed hostname itself. It never connects to the IP address the Guest supplied.

Upstream TLS session resumption is off on the re-origination cluster (`max_session_keys: 0`): Envoy keeps one session cache per cluster, not per server name, so a CDN that shares ticket keys across names resumed one name's session for another and every later connection to the second name failed (P1.G). Any future upstream cluster with automatic SNI needs the same.

A policy change re-pushes only the internal listener's `filter_chain_matcher`; Envoy applies it in place and open tunnels are kept (measured in P1.9), so every filter chain is fixed and only the matcher depends on policy. Wildcard server names use regex predicates, not Envoy's work-in-progress `domain_matcher`.

Because the gateway keeps open tunnels, a stream that outlived a narrowing of its policy would be re-decided only per request, and a passthrough or WebSocket stream never (P5.2 finding 1). The Tunnel closes that gap per Sandbox (D97, P5.11). `boxe-node` keeps each Sandbox's compiled slots (`Policy.Slots()`: pattern, leg, port, verdict, audit) and compares them 1 s after the last change of any EgressPolicy or of the Sandbox's labels, and no later than 5 s after the first change of a burst, so constant churn cannot postpone the comparison (Q205). A change is additive when every old slot survives identically and no added slot is a Deny or is more specific than an old slot with a different verdict (`policy.Additive`). An additive change resets nothing. Any other change resets every tunnel of that Sandbox with a TCP RST at once (t0), and at t0 + 90 s the tunnels opened in between, because a gateway replica can admit on a stale view for up to the measured 83 s. Each reset is logged and counted (`boxe_node_tunnel_policy_resets_total{phase}`). There is no maximum connection duration; Q39's one-hour idle timeout stands.

`boxe-node` judges its own freshness from positive proof (D98, P5.11, `internal/freshness`), because client-go reports no error when a watch dies with its connection (P5.2 finding 2). Every informer's watch is wrapped and counts as established from a successful List or Watch until its channel closes, and `boxe-node` GETs its own Node every 10 s with a 5 s timeout. One informer without an established watch for 30 s, or no successful heartbeat for 30 s, makes it stale (`boxe_node_api_stale` 1, alert `BoxeNodeAPIStale`). While stale its DNS relay answers SERVFAIL for every name and ingress delivery refuses new streams. The rule set is untouched, and old and new tunnels continue, because the gateway decides each CONNECT. It is fresh again once every watch is re-established and a heartbeat has succeeded since it went stale, and then the D97 comparison runs against the re-listed policies.

Envoy reuses connections to its internal listener, and their filter state belongs to whichever tunnel opened them. Every filter-state value that affects routing or identity (Sandbox identity, policy, dialed authority) must therefore be part of the connection-pool key, or one Sandbox's requests can be routed under another tunnel's state (P0.6).

Streaming responses (server-sent events) pass through. WebSocket upgrades are allowed when the handshake request passes policy; frames after the handshake are opaque.

### Egress Policy

A namespaced object that selects Sandboxes by label within its own namespace. Rules only allow. A Sandbox's effective policy is the union of the rules of every policy that selects it. A Sandbox selected by no policy has no egress, including DNS.

```yaml
apiVersion: boxe.samueltorres.github.io/v1alpha1   # group name provisional
kind: EgressPolicy
metadata:
  name: coding-agent
  namespace: research
spec:
  sandboxSelector:
    matchLabels: {boxe.dev/profile: coding}
  enforcementMode: Enforce          # or Audit: allow, and record, route denials on the hosts this policy names
  rules:
  - https:
      hosts: [api.anthropic.com]
      routes:
      - methods: [POST]
        paths: [/v1/messages, /v1/messages/count_tokens]
      effects:
        replaceHeaders:
        - header: x-api-key
          credentialUri: boxe-secret://k8s.boxe.dev/research/anthropic/api-key
  - https:
      hosts: [api.github.com]
      routes:
      - methods: [GET, HEAD]
        paths: [/repos/acme/*, /repos/acme/*/pulls, /repos/acme/*/contents/*]
      effects:
        replaceHeaders:
        - header: Authorization
          prefix: "Bearer "
          credentialUri: boxe-secret://k8s.boxe.dev/research/github-readonly/token
  - https:
      hosts: ["*.s3.eu-west-1.amazonaws.com", sts.eu-west-1.amazonaws.com]
      effects:
        resignAwsSigV4:
          credentialUri: boxe-secret://aws.boxe.dev/role/arn:aws:iam::123456789012:role/research-sandbox
  - https:
      hosts: ["*.research.sandboxes.internal"]
      effects:
        sandboxToken: {audience: boxe-ingress}
  - https:
      hosts: [pypi.org, files.pythonhosted.org]
      routes:
      - methods: [GET, HEAD]
  - tlsPassthrough:
      hosts: [pinned.example.com]
      ports: [443]
```

Semantics:

- `hosts` entries are an exact name, `*.name` (exactly one label), or `*`.
- `routes` omitted means any method and path. `paths` omitted means any path.
- *For the user's review (P2.G, D58):* routes match the method and path, never the query string. Routes therefore cannot tell apart operations that differ only in the query: `?action=` style APIs, S3 subresources such as `?acl` or `?delete`, GraphQL over GET, or Git's `info/refs?service=git-receive-pack` from `?service=git-upload-pack`. A read-only Git rule still denies push, because the write is `POST /<repo>/git-receive-pack`; the receive-pack advertisement it allows is a read of ref names and object IDs, which may be more than a clone lists (`receive.hideRefs` differs from `uploadpack.hideRefs`, and it carries `.have` lines and its own capabilities). Query constraints are on the roadmap (section 13).
- *For the user's review (P2.2, D16–D21):* a route's `methods` is required, from `GET HEAD POST PUT PATCH DELETE OPTIONS` (case-sensitive; any other method matches no route). `routes: []` allows no request: the host is still Inspected and each request gets 403. The most specific host pattern decides, as for host verdicts; the routes add up across the rules, of any policy, that name that pattern, leg and port, and a less specific pattern's routes add nothing.
- If two rules that apply to the same Sandbox name the same host and port with different credential effects, or one as `https` and another as `tlsPassthrough`, both policies are marked rejected and the host is denied. A rejected policy fails closed: it allows nothing and keeps denying its hosts.
- *For the user's review (P2.5, D40–D45):* `enforcementMode: Audit` relaxes requests, not hosts. An Audit policy's hosts get the verdicts they would get enforced; a request on them that no route allows is forwarded, without any credential, and logged as would-deny with its reason. Hosts no rule names stay denied. Enforce policies, and rejected policies of either mode, decide first wherever they name any matching pattern on the leg and port, even a less specific one; Audit rules decide only where none does, and an Audit rule shadowed that way is named in its policy's condition, never silently inert. A rejected Audit policy denies its hosts like any rejected policy.
  - To discover which hosts a Sandbox needs, an Audit rule with `hosts: ["*"]` and `routes: []` forwards and records every request to any name not otherwise decided, on the rule's ports. That is an open door for the Sandboxes it selects, visible as such in the policy and in every would-deny event, and it shows only inspected and cleartext traffic: a client that pins its server's certificate fails against the minted leaf, and passthrough traffic is never seen as requests.
  - Switching an Audit policy to Enforce can change decisions Audit never showed: where an Enforce rule at a less specific pattern decided over one of its rules, the switched rule, now more specific, decides instead.
  - Applying an Audit policy has side effects before it is enforced: a rule that conflicts with an Enforce policy's rule rejects that Enforce policy too, and an Audit policy that is rejected (broken or conflicting) denies the hosts it names, even where an Enforce wildcard would otherwise allow them.
- `boxe-controller` writes each policy's `Accepted` condition: `True`, or `False` with `Invalid` or `Conflict` (rejected for some running Sandbox it selects), and a message saying what is wrong. The status is reporting only; the gateway rejects and denies by itself. `Accepted=True` means no conflict among the Sandboxes running now: one that starts later can still reject the policy. The condition can be stale while the controller cannot trust its caches; `boxe_egress_policy_status_syncs_total{result="unready"}` growing is the signal.
- *For the user's review (D81):* `boxe-controller` writes status only from a trusted state: the CRD's schema revision is current, its last EgressPolicy LIST passed the sentinel gate and the cached sentinel is intact. Otherwise it writes nothing, not even to report the skew, and the conditions go stale; the gauges `boxe_egress_policy_crd_schema_outdated` and `boxe_egress_policy_schema_sentinel_invalid` and its log say why. The reason: an API server stores every write, a status write included, as it decodes the stored object, so a write under an older schema stores the policy pruned for good. Every status write is a JSON patch whose first op tests `/spec` against the spec as served in the trusted LIST, so the API server itself refuses (422) a write the controller has not yet seen to be unsafe. The former reasons `SchemaOutdated` and `SchemaSentinelInvalid` are retired. Writes by anyone else cannot prune under a CRD of revision 7 or later, which is non-pruning (D82, below); under an older CRD they still do, which the CRD revision guard keeps from being applied by accident.
- *For the user's review (D90, D91, D11):* a rule names a credential by URI, `boxe-secret://<provider>/<path>`, never a Secret object. The k8s provider serves a Secret only after two checks: the grant table (ConfigMap `boxe-system/boxe-credprovider-k8s-grants`, default deny, not shipped by the install, watched live) must let the Sandbox's namespace read the Secret's namespace, and the Secret must carry the label `boxe.dev/credential: "true"`. Being allowed to write policy reaches no Secret, not even one in the policy's own namespace.
- `effects` holds exactly one of `replaceHeaders`, `resignAwsSigV4` and `sandboxToken` (P5.9 a, D92).
- Policy changes take effect within seconds on new requests. The gateway caches policy briefly and denies if it cannot determine the policy.
- Who may write policy is decided by Kubernetes RBAC on the namespace.

**CRD skew guard** (*for the user's review*, P2.2, D25, amended by D80 and D82). An API server holding an older EgressPolicy CRD prunes the fields it does not know, on read and on every write. If one of them is a field whose absence allows more, such as `routes` or `paths`, the policy is served, or stored for good, allowing more than was written, and nothing downstream can tell. So:

- **API rule:** a field whose absence allows more is never added to an already released API version. It ships in a new version.
- **Revision marker:** until v1alpha1 is released, the CRD carries a schema-revision annotation (`boxe.samueltorres.github.io/schema-revision`). The schema is at revision 7: revision 6 changed `credential` to `effects` in place (ADR 0006, D95), and revision 7 made the schema non-pruning (D82). The revision is bumped with every such field, and a unit test holds the bump to a golden list of fields.
- **Non-pruning schema** (D82, P5.12): from revision 7 every object node under `spec` of the EgressPolicy and IngressPolicy CRDs carries `x-kubernetes-preserve-unknown-fields: true` (`hack/crd-preserve`, run by `make generate`; a unit test checks every node). An API server holding such a CRD, or a later one stripped of fields but not of its markers, keeps the fields it does not know, on read and on every write, whoever writes. Known fields are validated as before, CEL rules included. A field the schema does not know is therefore accepted by the API server and stored: the gateways and `boxe-controller` reject such a policy as Invalid (it allows nothing and keeps denying its hosts), and `boxectl lint` reports it, but `kubectl apply` no longer refuses it.
- **CRD revision guard** (D82, P5.12): the ValidatingAdmissionPolicy `boxe-crd-revision` (`deploy/boxe/boxe-crd-guard.yaml`) refuses an update of the EgressPolicy CRD that lowers its revision, removes the annotation or makes it unreadable, so an older, pruning CRD is not applied by accident. A same-revision re-apply and an upgrade pass; a fresh install is not checked. Removing the policy, or deleting the CRD, takes a cluster admin.
- **Older CRD:** `boxe-extproc` reads that one CRD (RBAC by name). While its revision is missing, unreadable or lower than its own, every policy is undeterminable and everything is denied, as for any unknown policy state.
- **CRD changes:** on every change of the CRD's generation, the gateway re-opens its EgressPolicy watch, because objects already watched were decoded under the old schema.
- **Schema sentinel and the LIST gate** (D80): trust in the EgressPolicy cache rests on data decoded in the same response, not on time. The install creates one EgressPolicy, `boxe-system/boxe-schema-sentinel`, that sets every field whose absence allows more at every schema path where it exists (`routes`, their `paths` and `effects`, on `http` and `https`, and the selector's `matchLabels` and `matchExpressions`) to fixed values defined in Go (`v1alpha1.SchemaSentinel`). Every EgressPolicy LIST the gateway makes is one unpaged request (no `limit`, no `continue`, no streamed WatchList), and is trusted only if the sentinel in it is intact; otherwise nothing of it enters the cache, every policy is undeterminable and the gateway lists again with its backoff. This covers the first LIST, the LIST after a CRD change and relists after a watch expires. One response comes from one decoder, so an API server still decoding under the old schema prunes the sentinel along with every policy, whatever the resource version. From revision 7 the sentinel also carries an unknown field, `boxeSchemaCanary: D82`, at every preserved object node it can reach (`v1alpha1.SchemaCanaryNodes`; `resignAwsSigV4` and `sandboxToken` under `http` effects, which the CRD refuses, are left out), and the gate holds each canary intact: a CRD from before revision 7, or one whose markers were removed, prunes them, so the LIST is refused. The sentinel in the cache must also stay intact, which catches its deletion or a pruned watch event. A missing sentinel denies all egress until it is re-applied; it has no self-healing. The sentinel is never a policy: the gateway, `boxe-controller` and `boxectl` drop it by namespace and name, and its selector, which requires one key both to exist and not to exist, matches no Sandbox. Only the fields a gateway build knows are checked, so an older gateway runs under a newer sentinel, whose rules are append-only.
- **Install order:** the CRDs, then the sentinel (`deploy/boxe/schema-sentinel.yaml`, generated by `make generate`), then the gateway and the rest. Until the sentinel is listed intact the gateway denies all egress, so a different order only delays egress.
- **Newer CRD or a typo:** a policy holding fields the gateway does not know, written under a newer CRD or misspelled, is rejected as Invalid and keeps denying its hosts. Every component that decides from or reports on EgressPolicies decodes them with the gateway's decoder, `policy.Decode`, never through a typed client that would drop the field (Q218): `boxe-node`'s DNS relay answers none of such a policy's hosts and its D97 comparison counts turning Invalid as a narrowing; the console and `boxectl` show it Invalid.
- **Not covered** (D82): a deliberate downgrade below revision 7 with the guard removed, where third parties' writes prune as before; and a CRD at revision 7 or later whose markers were removed by hand, where the canaries deny all egress but writes made in that window still prune.

Because host verdicts, routes and credentials live in one object, a passthrough rule cannot silently take a host away from the route rules, which is the gap ate-gress's ADR 0001 describes for Substrate. See [ADR 0004](adr/0004-one-combined-egress-policy.md).

## 6. Credentials

The Guest sends a Placeholder wherever a real credential belongs. The gateway never reads a secret store. It calls a Credential Provider over mTLS with a credential URI and the Sandbox's SPIFFE ID, and the provider decides whether to answer. Every failure denies the request.

A rule names a credential as `boxe-secret://<provider>/<path>` (D90). The host selects a provider from the registry, the `credentialProviders` key of `boxe-system/boxe-install`: each entry has a name, an address, a SPIFFE ID and the RPCs it serves (`FetchSecret`, `FetchAWSCredentials`). The gateway dials each provider over mTLS and pins its SPIFFE ID, which must be a component identity in `boxe-system`, so no Team can present it. A host with no registered provider gets 403 with reason `credential_provider_unknown` and no call; a provider that does not serve the needed RPC gets 403 `credential_refused`. The compiler checks only the URI grammar, so a policy never becomes Invalid because of the install's registry; `boxectl lint` checks the bundled providers' path shapes (BX307) and flags other providers (BX308). The provider alone interprets the path (P5.9 i, j).

The bundled `k8s` provider (`k8s.boxe.dev`, path `<namespace>/<secret>/<key>`) keeps no copy of any Secret: it reads the Secret once per call, so a rotated, deleted or unlabelled Secret takes effect on the next request. It decides access in two steps (D91). First the grant table, ConfigMap `boxe-system/boxe-credprovider-k8s-grants`: one key per Sandbox namespace, whose value lists the Secret namespaces it may read. It grants nothing by default, is not shipped by the install, and is watched, so a change needs no restart (P5.9 k). Then the Secret must carry the label `boxe.dev/credential: "true"` (D11).

### Header replacement

The effect `replaceHeaders` (1 to 8 entries, each `{header, prefix, credentialUri | sandboxJwt}`, each header named once, D92) overwrites each named header with `prefix + secret` on requests that matched the rule and carry that header. Entries whose header is absent are skipped. The Guest's value is discarded unread. This covers bearer tokens, API-key headers and Basic authentication.

*For the user's review (P2.4, D50–D57):*

- The credential is the one of the rule that allowed the request, after routes: a denied request never causes a provider call. A request without the header is forwarded with nothing injected. A request carrying the header more than once is refused (403); a repeated header that Envoy's codec has already joined into one value (`Authorization` is one of those) reaches the gateway once and is replaced whole.
- Every rule naming the same host pattern, leg and port must give the same effects or none at all (the order of `replaceHeaders` entries does not matter); a credential on one and none on another is a conflict too, and rejects every policy involved. The usual case is a team-wide policy allowing a host without a credential and a per-agent policy adding one: put the credential on the team-wide rule too, or exclude the per-agent Sandboxes from the team-wide policy's `sandboxSelector` with `NotIn`; the conflict message names both fixes.
- `http` rules accept an effect only with `allowCleartextCredential: true`.
- The header name is an HTTP field name, matched without regard to case; headers that frame or route the request (`Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Upgrade` and the like) and the gateway's own (`x-request-id`, `boxe-*`, `x-envoy-*`) are refused at admission. `prefix` is at most 1024 bytes of printable ASCII, spaces allowed but not leading. The request is refused if its headers would exceed Envoy's 60 KiB limit once the credential is written.
- Provider refusals of the URI give 403 `credential_refused`; an unavailable provider, a timeout (4 s) or a refused gateway give 503 `credential_unavailable`. The request is not forwarded either way, and the provider's reason is in the decision event.
- The gateway keeps no copy of a value.
- *For the user's review (P2.G, D59):* the gateway does not inspect or rewrite responses: an allowed route whose response reflects request headers shows the secret to the Guest. Give credential rules routes, and allow only routes that do not reflect; `TRACE` and `CONNECT` never receive a credential (a credential slot refuses them with `route_not_matched`, even on a rule with routes omitted, which otherwise allows any method). Audit forwards a would-deny request without the credential (D43). `boxectl lint` warns (BX306) on a credential whose routes are omitted or reach every path below a `**`.
- Two layers decide who may call the provider: a NetworkPolicy admits its gRPC port only from `boxe-system` pods labelled `boxe.dev/credential-client: "true"` (set on `boxe-egress`), and the RPC refuses every identity but `boxe-egress`'s. A CNI that does not enforce NetworkPolicy leaves only the RPC check, which is enough on its own (D55).

### AWS SigV4

Setup, once per install: register the boxe token issuer as an IAM OIDC provider. Per Team: create a role whose trust policy accepts that provider with audience `sts.amazonaws.com` and a `sub` condition such as `spiffe://<trust-domain>/ns/research/sandbox/*`. This is the same shape as IRSA, with the Sandbox's SPIFFE ID in place of a service account.

Per request:

1. The Guest's AWS SDK signs with placeholder keys that the platform sets in its environment.
2. The gateway matches a `resignAwsSigV4` rule. It reads region and service from the credential scope in the Guest's `Authorization` header and checks them against the hostname.
3. The gateway asks the provider the rule's URI names, `boxe-secret://aws.boxe.dev/role/<role-arn>` for the role flow (D93), for credentials (`FetchAWSCredentials`, `docs/contracts/credential-provider.md`), passing the Sandbox's name and UID from its certificate. The provider mints a Sandbox Token with audience `sts.amazonaws.com` from `boxe-identity`, calls `AssumeRoleWithWebIdentity` with the identity name (the claim's name, as people know it) as the session name, refusing names that are not valid session names rather than truncating them (D36), and caches the result per (Sandbox UID, role) until shortly before expiry; a re-created Sandbox never receives its predecessor's credentials, and a failed refresh denies rather than serving credentials close to expiry. A trust-policy change reaches a Sandbox at its next refresh, at most 55 minutes later by default (D38). For S3-compatible stores without STS there is a static-key mode: a `k8s.boxe.dev` URI, `boxe-secret://k8s.boxe.dev/<namespace>/<secret>`, naming a Secret with fixed keys `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` (P3.3, P5.9 g). The `k8s` provider serves it, under the same grant table and label as any k8s credential, so `boxe-credprovider-aws` reads no Kubernetes object: it has no RBAC and no service account token.
4. The gateway strips the Guest's signature and re-signs as the last step, after all other header changes.

Because AWS itself checks the token's `sub` against the role's trust policy, a policy that names another Team's role gets nothing. CloudTrail shows the Sandbox as the session name.

Region and service are read from the Guest's credential scope and checked against the hostname (standard, FIPS, dual-stack, S3 virtual-hosted and path-style, STS, VPC endpoints); a custom endpoint (S3-compatible store, simulator, private DNS) needs the rule to name the expected region and service, so `resignAwsSigV4` carries an optional `endpoint` scope. The signer is `internal/sigv4`, pure, checked against AWS's published test suite and against the Go, Python and JavaScript SDKs (P3.2).

The role flow is shown against the Floci simulator, which verifies the Sandbox Token against boxe's JWKS and evaluates the trust policy's `sub`; AWS's own trust-policy evaluation, its OIDC fetch rules and the public issuer URL are not, and are carried to phase 6 (`docs/findings/P3.G.md`). `ROLE_DENIED` covers both a trust-policy refusal and a refused token; the provider's log (`detail`) tells them apart.

SigV4 refusals have their own reasons: `sigv4_invalid` (400, any request the signer cannot re-sign faithfully) and `body_too_large` (413, a buffered body above `--sigv4-body-limit`, default 1 MiB). The gateway caches role credentials only, by (role, SPIFFE ID, Sandbox UID), until expiry minus 5 minutes, and a refusal evicts them. As for every credential, TRACE and CONNECT are refused before any credential is fetched (D59). Envoy v1.39.5 ignores ext_proc mode overrides when `allowed_override_modes` is set, so it is not set; as a backstop the headers phase strips the Guest's `Authorization`, `X-Amz-Date` and `X-Amz-Security-Token`, so a request whose body phase never runs leaves unsigned (P3.4).

Install settings (P5.6): the trust domain, ingress domain, ingress audience and the credential provider registry (`credentialProviders`, D90) live in one immutable ConfigMap, `boxe-system/boxe-install`, applied with the namespace before anything else. Every component takes them as required environment variables from it (the gateway takes the registry as a flag, with no default; `[]` is an install with no provider), so a missing key keeps pods from starting and components cannot disagree; any authenticated user may `get` it (and only it), which is how `boxectl` builds SPIFFE IDs and hostnames.

IngressPolicy status (P5.6): boxe-controller writes `Accepted` from the gateway's own decode and validation, under the same D81 guard as EgressPolicy (an intact IngressPolicy schema sentinel in an unpaged LIST, and every write a JSON patch testing `/spec`). boxe-ingress decides only from the same trusted state (P5.7): while the IngressPolicy LIST or cached sentinel is not intact, or a watch opened under an older CRD generation, every resolved request is refused (`ingress_policy_untrusted` in the event, the uniform `403 not_allowed` on the wire, D66) and readiness fails. Both gateways and boxe-controller share one implementation of this guard, `policyschema.Watch`. The IngressPolicy schema is non-pruning too (D82): every object node under `spec` keeps unknown fields, and the IngressPolicy sentinel carries the same canary at each of them. The IngressPolicy CRD has no schema-revision annotation (P5.7), so the CRD revision guard does not cover it. Install order: namespace and settings, CRDs, both schema sentinels, then the components.

Sandbox Tokens (P4.6): an https rule may carry the effect `sandboxToken: {audience}`, only for hosts in the ingress domain and only with the install's ingress audience. boxe-egress strips any `boxe-sandbox-token` the Guest sent, on every request to every destination, mints a 15-minute token from boxe-identity (cached per Sandbox until 2 minutes before expiry, successes only), attaches exactly one, and sends the request to the boxe-ingress Service trusting only the ingress serving CA, with no client certificate (D61). The ingress domain is reserved: any other rule naming it is Invalid and `*` never matches a name in it, so a Guest reaches another Sandbox only through a token rule. New ingress-domain hostnames are limited per Sandbox (rate 0.1/s, burst 16, per egress replica; refused `429 ingress_rate_limited`, D67). WebSockets (HTTP/1.1) and SSE pass through both gateways without buffering.

Body handling:

| Request | What the gateway does |
|---|---|
| Carries `x-amz-content-sha256` with a hash, `UNSIGNED-PAYLOAD` or `STREAMING-UNSIGNED-PAYLOAD-TRAILER` (S3; the JavaScript SDK sends a hash on every request) | Re-signs from headers and streams the body |
| No hash header (most other services) | Buffers the body up to a size cap, hashes it, re-signs |
| Chunk-signed streaming upload (`STREAMING-AWS4-HMAC-SHA256-PAYLOAD`) | Rejects (v1) |

In Envoy terms the `ext_proc` is headers-only by default and requests the buffered body only for the second row.

Not supported in v1: presigned URLs generated inside the Guest, SigV4A (multi-region access points). Known traps to test for, both open bugs in OpenShell's implementation: canonicalisation of GET and query-API requests, and `Expect: 100-continue` uploads.

### Sandbox Token

The gateway attaches a Sandbox Token with the rule's audience in a dedicated header, for sandbox-to-sandbox calls (effect `sandboxToken`).

For an outside party that accepts OIDC tokens, a `replaceHeaders` entry may instead set `sandboxJwt: {audiences, expirationSeconds}` (D94). The gateway then replaces that header with a token for the calling Sandbox. `audiences` holds exactly one value (P5.9 c); the lifetime is 300 to 3600 s. The install's ingress audience and `sts.amazonaws.com` are reserved and refused (P5.9 d), and a `sandboxJwt` rule can never name an ingress hostname. Tokens are cached per Sandbox, audience and lifetime until a third of the lifetime is left (P5.9 f).

## 7. TLS interception and trust in the Guest

The MITM CA key lives with the certificate minter in `boxe-egress` (Secret `boxe-egress-mitm-ca`, mounted only into the minter). Its root is published as ClusterTrustBundle `boxe.dev:egress-mitm:primary` under signer `boxe.dev/egress-mitm`.

- Every Sandbox gets one bundle file, `/etc/boxe/trust/ca-bundle.pem`: Mozilla's public roots (ClusterTrustBundle `boxe.dev:public-roots:mozilla`, signer `boxe.dev/public-roots`, published by `hack/public-roots.sh` from a pinned extract) plus the boxe MITM root (signer `boxe.dev/egress-mitm`). A projected volume can select only one signer per source, so an init container joins the two files. Running Sandboxes keep the bundle they started with.
- `boxe-controller` renders this into every class-made Sandbox pod: the init container `trust`, from the install's `sandboxInitImage` (`boxe-install`), running as UID 1000 with a read-only root filesystem. A hand-written template does the same itself (`examples/sandbox-base/sandbox-template.yaml`).
- Container `main` gets `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `GIT_SSL_CAINFO`, `PIP_CERT`, `AWS_CA_BUNDLE`, `CARGO_HTTP_CAINFO`, `DENO_CERT`, `GRPC_DEFAULT_SSL_ROOTS_FILE_PATH` and `CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE`, all pointing at it. Neither a class nor a Sandbox may set these names. When it runs as root, the base image (`images/sandbox-base`) also installs the bundle into the system store, so tools that ignore the variables trust it too; at level `NonRoot` it cannot, and only the variables apply.
- Nested containers get the bundle by default: the base image wraps runc so every container dockerd or its built-in BuildKit starts gets a read-only bind of the bundle at `/dev/boxe/ca-bundle.pem` and the trust variables, unless it sets them itself or `BOXE_NESTED_TRUST=off`. This covers `docker run`, and `RUN curl`, `RUN pip install` and `RUN apk add` in builds, without leaking into built layers. It is a convenience, not enforcement: the buildx `docker-container` driver and tools that ignore both the variables and the system store need the bundle passed in by hand (P1.10).
- Publishing to `boxe.dev/public-roots` (the `attest` verb) is for platform admins only.
- Clients that pin certificates need a `tlsPassthrough` rule and get no credential injection.

## 8. Ingress

A Sandbox is reachable only through `boxe-ingress`. Shell and exec stay on the Kubernetes API under RBAC.

Each exposed port has a hostname of the form `<port>-<sandbox>.<namespace>.<ingress-domain>`.

| Caller | Authenticated by |
|---|---|
| Person | The organisation's OIDC login: a browser flow through one login host (`login.<ingress-domain>`) that sets a host-only `__Host-` session cookie per Sandbox hostname, or a bearer token for CLIs. The username is derived as the API server would (D2); a Person's credential is never forwarded to the Guest (P4.5) |
| Service | mTLS with its component SPIFFE certificate |
| Sandbox | A Sandbox Token attached by the Egress Gateway |

Path: the gateway authenticates the Caller, checks the target Sandbox's Ingress Rules, and forwards over mTLS (HTTP/2 CONNECT to `boxe-node:9444`, `docs/contracts/ingress-delivery.md`) to `boxe-node` on the Sandbox's node, which accepts only the Ingress Gateway, re-checks the live binding and UIDs, and delivers from a marked socket to the Sandbox's port. Only TCP ports the Sandbox's pod declares can be reached (for a class-made Sandbox, the Sandbox's own `spec.ports`, which its creator chooses, Q216), checked by both the gateway and the node (D26); the gateway owns the one idle limit on delivered connections (D27). Each delivery is a decision event in the node's `delivery` stage. Every refusal between Caller authentication and admission is the same `403 not_allowed` on the wire, so a Caller learns nothing about Sandboxes it is not admitted to; the precise reason is in the decision event (D66). Serving certificates are minted per hostname from a CA name-constrained to the ingress domain, with a cap on live leaves and a rate limit on new names per replica (D60). The gateway strips any caller-supplied identity headers and sets one header naming the verified Caller, so applications in the Guest can make their own decisions.

**Who opens a port (Q216, decided by the user on 2026-11-30).** A class-made Sandbox's ports are its own: its creator lists them in `spec.ports`, and the renderer declares exactly those as `containerPort`s, so D26's checks at the gateway and the node read them unchanged. Declaring a port only makes it reachable in principle; an IngressPolicy still decides who may reach it, and with none nobody can. The trade-off: a Sandbox's creator now decides which of its own ports may receive ingress, where before the admin's class did. A namespace-wide IngressPolicy (or any whose selector covers many Sandboxes) therefore opens a port on any Sandbox it selects whose creator declared that port, not only on Sandboxes whose admin-written class declared it. A Team that wants a port open only on some Sandboxes selects them more narrowly (by `boxe.dev/class`, or by `boxe.dev/sandbox` once P8.2 builds it).

Ingress Rules are default deny and live in a namespaced `IngressPolicy` that selects Sandboxes by label:

```yaml
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: IngressPolicy
metadata:
  name: coding-agent
  namespace: research
spec:
  sandboxSelector:
    matchLabels: {boxe.dev/profile: coding}
  rules:
  - ports: [8080]
    from:
    - creator: {}                              # whoever created the Sandbox
    - groups: [research-team]                  # OIDC group
    - sandboxes: {matchLabels: {boxe.dev/profile: coding}}
  - ports: [9000]
    from:
    - spiffeIDs: ["spiffe://<trust-domain>/ns/ci/sa/runner"]
```

The creator is stamped at admission as annotation `boxe.dev/creator` (the API server's username of the requester) on the boxe `Sandbox`, on a `SandboxClaim` written directly, or on an agent-sandbox Sandbox created directly, and agent-sandbox propagates it to the Sandbox's pod; it is not on an adopted agent-sandbox Sandbox's own metadata. A boxe Sandbox's claim gets the stamp from `boxe-controller`, which creates the claim as itself and copies the boxe Sandbox's stamp onto it (D105). Admission policies inside the API server (no webhook) forbid forging, changing or removing it; only the agent-sandbox controller may add it where none exists, and only `boxe-controller` may write a creator other than its own, on a claim controlled by the same-named boxe Sandbox (`docs/contracts/creator-stamp.md`, P4.2, P8.1).

### Sandbox to sandbox

Sandbox A calls `https://8080-b.research.sandboxes.internal/`:

1. A's DNS relay answers only if A's Egress Policy covers the name.
2. A's Tunnel carries the connection to `boxe-egress` under A's Sandbox Certificate.
3. The Egress Gateway applies A's policy and attaches a Sandbox Token naming A.
4. `boxe-ingress` validates the token and checks B's Ingress Rules for A.
5. `boxe-node` delivers to B's port.

There is no direct pod-to-pod path. It is enforced at each Sandbox's interface on the node: all Sandbox TCP is redirected to its Tunnel (so a connection to another pod or a node gets the Egress Gateway's `not_covered` 403), and other UDP and ICMP are dropped; `TestGatePhase4` probes it on one node and across nodes. A Sandbox that no Egress Policy selects has its connections reset at the gateway. This is the intended transport for A2A between agents: A2A is HTTP with server-sent events, which both gateways pass.

## 9. Running anything in the Guest

- RuntimeClass: Kata with Cloud Hypervisor on EKS. Firecracker lacks virtiofs and hotplug. Locally (kind on Apple Silicon) it is `kata-qemu`, the Go runtime with QEMU and huge-page-backed Guest memory, because kata-deploy ships Cloud Hypervisor for amd64 only and the Rust runtime cannot use huge pages (P0.2). Phase 6 re-runs everything on Cloud Hypervisor.
- What agent code may do to its own Guest is the class's security level (D123), chosen by the platform admin and never by the Sandbox:

  | Level | For | Container `main` |
  |---|---|---|
  | `NonRoot` (also when the class sets no `security`) | A small agent with nothing extra | UID and GID 1000 (pod `fsGroup` 1000 too), `runAsNonRoot`, no privilege escalation, every capability dropped, seccomp `RuntimeDefault` |
  | `Root` | Agents that install packages or need a few capabilities | UID 0, the runtime's default capabilities plus the class's `addCapabilities`, seccomp `RuntimeDefault`, not privileged |
  | `Privileged` | Docker and other nested containers | `privileged: true`, UID 0, seccomp `Unconfined` |

  Capabilities only add; there is no drop list, and a class that wants fewer uses `NonRoot`. The UID of `NonRoot` is fixed at 1000. Both are provisional (P8.4). The levels decide nothing about the node: the fixed rules of section 4 hold at every level.
- `privileged_without_host_devices = true` in the Kata runtime config, so `privileged: true` grants root and capabilities inside the VM only. Safe to grant because nothing in the VM enforces anything. `Privileged` rests on this setting, so `boxe-node` checks it: it reads the RuntimeClass's handler, asks the CRI runtime for its verbose status, and registers a privileged Sandbox pod only when `containerd.runtimes.<handler>.privileged_without_host_devices` is `true` there. A runtime that does not report it (not containerd), an unknown handler, `false` or any error leaves the pod unregistered, logged with reason `privileged_host_devices`. The answer is cached for a minute (P8.4, *provisional*).
- Docker's storage directory needs a block-backed filesystem, because overlayfs cannot sit on virtiofs. Locally: an ext4 image on an emptyDir, loop-mounted in the Guest (P0.2). On EKS: test a block-mode PVC.
- Every Sandbox sets a memory limit; Kata sizes the VM from it.
- The `docker:dind` base image declares `VOLUME /var/lib/docker`, so that path is already a virtio-fs mount; the base image's start script checks the filesystem type and loop-mounts the ext4 image over anything that cannot back overlayfs.
- The Kata guest kernel already has overlayfs, bridge, veth, nftables and user namespaces.
- No Kubernetes service account token is mounted.
- Persistent workspaces and stop/start use agent-sandbox's PVC-based suspend. RAM snapshot is later work; the identity rules in section 3 already allow for it.

### Sandboxes and their lifecycle

A Sandbox is a boxe `Sandbox` (`sandboxes.boxe.samueltorres.github.io`, kind `Sandbox`, shortName `box`, category `boxe`; ADR 0008, D100, D106), a namespaced object made from a `SandboxClass` (`sandboxclasses.boxe.samueltorres.github.io`, shortName `boxclass`; D112). Its name is the identity name, a DNS label of at most 63 characters, checked by the CRD. Its spec cannot change (D111, D116) and has no lifetime (D107, D118).

A `SandboxClass` is cluster-scoped and written only by platform admins. It holds typed fields, never a pod template (D114): `runtimeClassName` (one of the install's `sandboxRuntimeClasses`), `image` (`default`, and `allowed`: absent means the default only, exactly `["*"]` means any image, otherwise exact repositories or prefixes ending in `/`), `resources` (`default`, and an optional `max`; a value left out of `max` is the default), `security` (the level above; at `NonRoot` also `runAsUser` and `runAsGroup`, 1000 when absent and never 0, Q215), `labels` (keys under `boxe.dev/`, never `boxe.dev/sandbox` or `boxe.dev/class`), `env`, `disk` (one emptyDir), `readyCommand` (an exec readiness probe) and `placement` (a node selector and tolerations that only narrow or add to boxe's own; no wildcard toleration and none of `boxe.dev/not-enforcing`). Every field's absence allows less. `boxe-controller` writes the class's `Accepted` condition: `True`, or `False` with reason `Invalid` and every problem found.

A Sandbox names its class in `className` and may set, inside the class's bounds, `image`, `command` (replaces the image's ENTRYPOINT), `args` (replaces its CMD), `env` and `resources` (D115), and declares its own TCP `ports` (at most 16; absent, none, Q216). Its env only adds names: one the class or boxe already sets is refused. Nothing in the spec sets labels, annotations, security or policy, and the Sandbox object's own labels and annotations are never copied down. Creating a Sandbox of class `x` in namespace `n` needs the verb `use` on `sandboxclasses`, resource name `x`, in `n`: the `boxe-sandbox-class-use` admission policy asks the authorizer as the requesting user, with live groups, so a Role and RoleBinding in the Team's namespace grant it (D113, provisional). No grant, no Sandbox. Every authenticated user may read classes (`boxe-sandboxclass-reader`); reading one grants nothing.

`boxe-controller` reads the class once, when it first renders the Sandbox's backend objects (D116), and records its name, UID and generation in the status. It checks the class and the Sandbox's choices (`internal/sandboxrender`), renders the pod with the fixed rules of section 4 and the class's level, and creates two objects in the Sandbox's namespace, both named `boxe-<Sandbox UID>` and controlled by the Sandbox: a `SandboxTemplate` holding the pod, and a `SandboxWarmPool` with no replicas that names it (D120). Commands, args and env are literal: every `$` is escaped, so the kubelet's `$(VAR)` expansion never applies. The rendered pod carries no annotations of the class's or the Sandbox's (so no `io.katacontainers.*` setting can be asked for; the creator stamp reaches the pod through the claim), the label `boxe.dev/class: <class>` beside the class's labels, boxe's node selector and toleration, and the trust init container (section 7). A later change to the class, or its deletion, does not touch a Sandbox already rendered; a backend object someone deletes is rendered again against the class as it then is, and the Sandbox fails closed if it no longer fits. A Sandbox outside its class gets no backend objects.

`boxe-controller` then creates an agent-sandbox `SandboxClaim` of the Sandbox's name that names that pool, created as `boxe-controller` itself, with the boxe Sandbox's creator stamp copied into both places the claim carries it and a controller ownerReference to the boxe Sandbox by UID (D105). From the empty pool agent-sandbox creates the Sandbox cold: class-made Sandboxes have no warm start until a namespaced `SandboxPool` kind is built (D121, P8.5; *provisional*). The claim stays the backend and the identity anchor (D120, provisional), so the identity, the SPIFFE ID (`.../sandbox/<name>`), audit and every policy see the one name, and nothing that reads the binding changed. Deleting the boxe Sandbox deletes the claim, the template and the pool, and agent-sandbox deletes the agent-sandbox Sandbox and its pod. `boxe-controller` never adopts: a same-named claim, template or pool it did not create for this Sandbox is left alone and the Sandbox reports `Failed`, reason `ClaimNotOwned` or `BackendNotOwned`, so the object survives the Sandbox's deletion. It makes no claim while it cannot read the Sandbox's stamp, or the Sandbox has none, and a refused create leaves the Sandbox `Failed` with the API server's reason (fail closed). Agent-sandbox is a backend behind the boxe Sandbox: its kinds and keys are named only in `internal/sandboxbinding` and `internal/sandboxrender`, and reached only through them and the reconciler (`internal/sandboxreconcile`).

The Sandbox's status reports what the claim, the agent-sandbox Sandbox, the pod, the selecting policies and boxe-node's certificate records say: phase (`Pending`, `Ready`, `Failed`), the class as read, the `Claimed` and `Ready` conditions (`Claimed=False` says why there is no claim: `ClassNotFound`, `ClassNotAccepted`, `ImageNotAllowed`, `ResourcesNotAllowed`, `EnvNotAllowed`, `BackendNotOwned`, `BackendRefused`, `ClaimNotOwned`, `CreatorMismatch`, `ClaimRefused`, `NoCreator` or `SandboxUnreadable`; D122), the SPIFFE ID, the binding, the boxe.dev/ labels, each selecting EgressPolicy and IngressPolicy with its `Accepted` condition, the ingress hostnames and warnings. It reports; it never decides: the gateways and `boxe-node` enforce from their own reads and never read the boxe Sandbox. boxe-node records each installed Sandbox Certificate (first issue and every renewal) as an `events.k8s.io/v1` Event on the Sandbox's pod, carrying the SPIFFE ID, serial and expiry only; the `boxe-node-certificate-events` admission policy lets only boxe-node, for its own node, create them and nobody update them. It is a read-only record for the status and `boxectl`; nothing enforces on it (P5.5).

The easy path is `boxectl sandbox create <name> --class <class>`, which checks the Sandbox's choices against the class, writes a boxe Sandbox as the user and waits until its status says boxe has wired it, then prints its identity, the policies that select it and its ingress hostnames; `boxectl sandbox classes` lists the classes the user may use and the policies each would get. Ordinary users need boxe `Sandbox` create, get, list and delete, `use` on each class they may use, read on pods, Events and both policy kinds, and `pods/exec` create; they need no rights on agent-sandbox kinds (D99, D105). `SandboxClaim` create is opt-in: a claim written directly keeps working, stamped with its writer, and `boxectl` still reads, enters and deletes it (D109). Policies select Sandboxes by the labels the class gives the pod (`boxe.dev/class` and the class's `labels`), and, once P8.2 is built, by `boxe.dev/sandbox` for one Sandbox; a claim can only add labels in agent-sandbox's allowlisted domain (`sandbox.users.io` by default) and cannot choose its policy. The `boxe-class-label` admission policy keeps `boxe.dev/class` boxe's: only `boxe-controller` may set it on a `SandboxTemplate`, and only agent-sandbox's controller on an agent-sandbox Sandbox or a pod (D117). Platforms create boxe Sandboxes with their own identity, which the stamp then names; `boxe-controller` is the one exception to the rule below, by D105. Any other controller that creates claims or agent-sandbox Sandboxes for a user must impersonate that user (RBAC `impersonate` on `users`, scoped by name), so the stamp records the user and the audit log both identities. Writing `SandboxClass`, agent-sandbox `Sandbox` or `SandboxTemplate` objects, which choose labels freely, is reserved for platform admins (and, for templates, team leads). A hand-written template with its own warm pool and a direct claim stays the admins' escape hatch, the only way to warm starts for now, and is policed by `boxe-sandbox-pod` like any pod (`examples/sandbox-base/sandbox-template.yaml`). The Guest cannot change any of it.

## 10. Observability

Optional Prometheus alert rules ship in `deploy/monitoring/prometheus-rules.yaml` for the ingress minting limits (P5.2) and `boxe-node`'s API freshness (`BoxeNodeAPIStale`, D98), checked against the code by a test; `docs/operator-guide.md` has the runbook and lists the other gauges and counters to alert on (P5.8). DNS for the ingress domain is the install's job (`docs/install.md`).

- Every decision is logged as exactly one structured event (`docs/contracts/decision-event.md`): accepted and refused tunnels, each inspected or passthrough connection, each request, each DNS query, and later credential injections (reference only, never the value) and ingress decisions. Each carries the Sandbox identity, the rule that decided, host, method and path. Events from both gateway replicas are read together.
- A Guest cannot flood the log: each Sandbox has an event budget (100 per second, burst 1000). Beyond it decisions are still enforced and counted, and the suppressed events are replaced by periodic summaries with counts, so no deny disappears silently.
- Metrics: `boxe_decisions_total` by component, stage, decision and reason (never hostnames or Sandbox names as labels), plus suppression and log-health counters, on `boxe-extproc` and `boxe-node`.
- Policies have an Audit mode that allows and records what would have been denied, for rolling out a policy before enforcing it (route denials on the hosts it names, section 5).
- `boxe-controller` exports the number of policies by accepted or rejected state, reason and mode (`boxe_egress_policies`), and whether the CRD skew guard is denying everything (`boxe_egress_policy_crd_schema_outdated` for the CRD's revision, `boxe_egress_policy_schema_sentinel_invalid` for a missing or pruned schema sentinel). Its Sandbox reconciler counts `boxe_sandbox_reconciles_total` by result (the phase written, or `error`).
- Metrics per decision and reason, as in ate-gress.

## 11. Threat model

The adversary is the Guest: arbitrary code with root in the VM, possibly steered by prompt injection.

| Threat | Mitigation |
|---|---|
| Escape the sandbox | VM boundary (Kata). Dedicated nodes limit what an escape reaches. |
| Reach the network without the gateway | Rules on the host end of the pod's interface; standing drop for unregistered interfaces. |
| Reach metadata, kubelet, Kubernetes API, other pods | All TCP is redirected to the gateway; no service account token in the Guest. |
| Impersonate another Sandbox | Identity comes from the arrival interface and a certificate the Guest never holds. Unique-ID check on every connection. |
| Steal a credential | Credentials exist only in the gateway and providers. Injection only on requests that matched a rule for that host, and only from Secrets their owner labelled `boxe.dev/credential: "true"` in a namespace an admin granted the Sandbox's (D91); subject to the reflecting-upstream residual risk below (*for the user's review*, P2.G). |
| Send a credential to the wrong place | The gateway dials the policed hostname itself; injection is bound to the rule's hosts. |
| Use an allowed credential beyond intent | Method and path rules; IAM role scoping; ambiguous paths denied. |
| Exfiltrate over DNS | The relay answers only names the policy covers. |
| Reach another Sandbox directly | No pod-to-pod path; ingress default deny. |
| Use another Team's secrets or roles | The k8s provider's default-deny grant table and the Secret label bind credential URIs to granted namespaces (D91); AWS checks the token's `sub`. |
| Tamper with policy | The Guest has no Kubernetes credentials. |

Residual risks, stated plainly:

- **Allowed destinations are exfiltration channels.** A Guest that may `POST` to an API can send data there. Route rules narrow this; they do not remove it.
- **Wildcard host rules allow DNS tunnelling** to that domain's name servers.
- **An upstream that echoes credentials in responses** would show them to the Guest. Responses are not rewritten. *For the user's review (P2.G, D59):* `TRACE` and `CONNECT` never receive a credential; give credential rules routes and allow only routes whose responses do not reflect request headers.
- **Routes do not see the query string** (*for the user's review*, P2.G, D58): operations that differ only in the query (`?action=`, S3 `?acl`/`?delete`, GraphQL over GET) cannot be allowed one without the other.
- **WebSocket frames and passthrough TLS are opaque.**
- **A narrowed policy cuts held streams coarsely and not always** (D97). A narrowing resets all of the Sandbox's streams, not only the affected ones. A WebSocket survives a narrowing that changes only routes while its host stays inspected (slots do not include routes). Streams survive while `boxe-node` is stale; the comparison runs when it is fresh again.
- **`boxe-node` answers from a stale view for up to 30 s** after it loses the API (D98), and an API outage longer than that stops DNS for every Sandbox on the node. The gateways' own stale window under an API partition is about 83 s (P5.2 finding 4); D97's 90 s window covers it. Adopting the freshness package in the gateways is a follow-up.
- **`boxe-node` is privileged and trusted with every Sandbox on its node.** A compromise of a sandbox node exposes those Sandboxes' certificates (one hour) but no stored secrets.
- **The ingress domain is one browser site.** A page served by Sandbox A can make a browser send a request carrying B's session cookie to B (cross-site request forgery between Sandboxes, SameSite=Lax limits it to top-level navigations). Phase 6 should register the ingress domain as a public suffix.
- **Class and template authors are trusted.** Since P5.10 the VM, the service account token and the probes are enforced at admission, so a class or template author decides only labels (and so policies), and a class's author the security level, which reaches the Guest only; see `docs/threat-matrix.md` for each threat row's test. Whoever can write a `SandboxClass`, a `SandboxTemplate` or an agent-sandbox `Sandbox` can select any policy in the namespaces it reaches. Whoever creates a boxe Sandbox or a claim cannot.
- **Kata, the kernel, the hypervisor and Envoy are trusted.**

## 12. Build phases

### Environments

| Environment | Used for | Notes |
|---|---|---|
| kind on a Linux VM with nested virtualisation | All development and testing through phase 4 | On Apple Silicon (M3 or later) the VM is Lima with `--nested-virt`; Docker Desktop's VM has no `/dev/kvm`. arm64, so images are built for both architectures. PodCertificate feature gates are switched on in the kind config. |
| AWS simulator in the cluster (Floci) | The SigV4 path in phase 3 | Checks re-signed requests against keys it issued, verifies Sandbox Tokens against the issuer's JWKS in `AssumeRoleWithWebIdentity`, evaluates the role's `sub` and `aud` conditions, and enforces the role's policy. It is not AWS: phase 6 covers AWS's own trust-policy evaluation and OIDC fetch rules. |
| EKS and a real AWS account | Pre-production check | Verifies what the local setup cannot: coexistence with the VPC CNI's rules, nested virtualisation on EC2, PodCertificates on EKS 1.37, and AWS accepting Sandbox Tokens from the public issuer. |

**Phase 0: prove the risky assumptions, on kind.** Nothing else starts until these hold. Results are in `docs/findings/P0.*.md`.

1. Kata with Cloud Hypervisor as a RuntimeClass inside a kind node on arm64 under nested virtualisation, running dockerd and building an image in a privileged Guest. Substrate runs Cloud Hypervisor this way but launches it itself, so the Kata shim path is untested.
2. nftables on the host-side interface under kind's CNI: redirect, standing drop, no leaks, coexistence with kube-proxy. Fallback if it fails: Kata's experimental `l3forwarding` mode.
3. How an agent-sandbox claim binds a warm VM to a Sandbox, and where the labels and unique IDs boxe needs appear.
4. PodCertificates on kind with the feature gates on.

**Phase 1: host-level egress.** `boxe-node`, `boxe-identity` (certificates only), `boxe-egress` with host verdicts and MITM, the DNS relay, the `EgressPolicy` object, trust bundle delivery, decision logging.

**Phase 2: routes and static credentials.** ate-gress's matching engine (copied in), header replacement, the `k8s` provider, Audit mode, `boxectl`.

**Phase 3: AWS.** Sandbox Tokens, the OIDC issuer, the `aws` provider, SigV4 re-signing with body buffering, tested against the simulator.

**Phase 4: ingress.** `boxe-ingress`, `IngressPolicy`, creator stamping, sandbox-to-sandbox.

**Phase 5: hardening.** Fuzzing the matcher and signer, failure-mode tests, a base image, docs.

**Phase 6: EKS.** The pre-production check from the environments table, including the real IRSA-style flow.

## 13. Roadmap after v1

Ordered by how soon they pay off.

| Item | Inspired by | Note |
|---|---|---|
| Turn denied requests into proposed policy rules for a person to approve | OpenShell policy advisor | The decision log already holds what this needs. |
| Refreshing credentials: OAuth refresh, GitHub App installation tokens, token exchange | OpenShell providers, Substrate #1661 | New Credential Providers; no gateway change. |
| Protocol-aware rules for MCP and GraphQL | OpenShell | Needs request bodies and a parser per protocol. |
| Query constraints on routes | P2.G (D58) | *For the user's review.* A field whose absence allows more: after v1alpha1 is released it ships only in a new API version (D25), so the cheap moment is before release. |
| A2A between Sandboxes as a documented pattern | | Transport exists in v1. |
| Egress rate and bandwidth limits, quotas | Substrate | |
| Hostname-bound raw TCP (SSH, databases) | agent-sandbox #1045 discussion | No inspection or injection possible. |
| RAM snapshot and restore | Substrate | Identity model already permits it; needs Kata support or a different VM launcher. |
| Policy-aware model router | OpenShell inference router | |
| Vault and AWS Secrets Manager providers | | |
| Presigned URLs and SigV4A | Envoy's signer | |
| Follow agent-sandbox's planned identity association and claim-time network policy | agent-sandbox roadmap | Adopt if they land in a compatible shape. |

Never possible in this design: per-program rules ("only `curl` may reach this host"), because they require trusting something inside the Guest.

## 14. Not yet confirmed

These are written in as defaults but not explicitly agreed:

- The API group name (`boxe.samueltorres.github.io`).
- The ingress hostname scheme (`<port>-<sandbox>.<namespace>.<ingress-domain>`).
