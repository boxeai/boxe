# Phase 1: host-level egress

Outcome: a Guest reaches only hosts its Egress Policy allows, through the Egress Gateway, authenticated by a Sandbox Certificate it never holds. Verdicts are per host: Inspect, Passthrough, Deny. Routes and credentials come in phase 2.

Read architecture sections 3, 4, 5 and 7, and the phase 0 findings.

## P1.1 Repo scaffolding

Deliver: Go module, `Makefile` (`build`, `test`, `lint`, `images`, `deploy`, `e2e`), linter config, image builds loaded into the kind cluster, `deploy/` manifests applied by `make deploy`, CI running `test` and `lint`, a `NOTICE` file.

Done when `make build test lint` pass on an empty skeleton with one binary, and `make images deploy` puts that binary's pod in the cluster.

## P1.2 Contracts

Deliver, in `docs/contracts/` and `api/proto/`:
- **Tunnel to gateway:** the CONNECT request (authority, ALPN, client certificate), failure codes, and what the gateway verifies. Substrate's `docs/guides/network-egress.md` is the reference.
- **Sandbox Certificate profile:** SPIFFE ID form, lifetime, key type, and the extension carrying Sandbox unique ID and pod unique ID.
- **Identity service API:** `MintSandboxCertificate` request, response and the checks behind it.
- **Sandbox binding:** how a component maps a pod to its Sandbox, its labels and its claimed state, from the P0.3 finding.
- **Decision event:** the fields of one log record.

Done when each contract names both sides, every field, and every failure, and P1.5 through P1.9 can be built against them without reading each other's code.

## P1.3 EgressPolicy API and host-level engine

Deliver: `api/v1alpha1` `EgressPolicy` with `sandboxSelector`, `enforcementMode` and rules `http`, `https`, `tlsPassthrough` (hosts and ports only in this phase); the generated CRD; `internal/policy`, a pure package that compiles the policies selecting one Sandbox into a decision function.

Done when table tests cover:
- Host forms: exact, `*.name` matching exactly one label, `*`; IP literals match only `*`.
- Most specific rule wins; ports default per rule type.
- Union across policies; a Sandbox with no policy is denied everything.
- Conflicts (inspect versus passthrough on the same host and port) reject both policies and deny the host.
- The set of DNS names the policy covers, for the relay.
- CRD schema validation rejects malformed hosts and empty rule lists.
- Follow-up from P1.2: `sandboxSelector` may only use keys prefixed `boxe.dev/` (`docs/contracts/sandbox-binding.md`); not yet enforced.

## P1.4 Component identity

The signer also embeds the pod identity extension (node name and UID) and refuses Sandbox pods (`docs/contracts/component-certificate.md`).

Done (`docs/findings/P1.4.md`). Still open, for phase 5: CA rotation tooling (the pool format supports several CAs; rotating means editing the Secret by hand) and running the signer with more than one replica (no leader election yet).

Deliver: `cmd/boxe-podcert`, the PodCertificate signer forked from Substrate, with a configurable trust domain; CA key material in Secrets created at install; ClusterTrustBundles; `internal/tlsconfig` giving every component reloading mTLS client and server configurations.

Done when two test components authenticate each other by SPIFFE ID with certificates that rotate without restart, and a component with a different service account is refused.

## Shared packages

Owned by the first package that needs them, imported by the rest: `internal/sandboxcert` (Sandbox Certificate extension encode and decode, owned by P1.5) and `internal/sandboxbinding` (pod-to-Sandbox binding from the contract, owned by whichever of P1.5 or P1.6 lands first).

## P1.5 Identity service: Sandbox Certificates

Deliver: `cmd/boxe-identity` implementing `MintSandboxCertificate` per the contract, with its own CA.

Done when tests show it issues only if all hold, and refuses with a distinct error otherwise:
- The caller's certificate is `boxe-node`'s service account.
- The Sandbox's pod is scheduled on the caller's node.
- The pod unique ID in the request matches the live pod.
- The pod's binding is `Claimed` or `Direct` (`docs/contracts/sandbox-binding.md`).
And: only the public key is taken from the request; the certificate matches the profile; the CA root is published for the gateway.

## P1.6 Node agent: discovery and nftables

Deliver: `cmd/boxe-node` as a DaemonSet on sandbox nodes; watches pods on its node and their Sandboxes; resolves each host-side interface; programs the rule set and the standing drop from the P0.4 finding; removes rules when a Sandbox goes away.

Done when:
- Every check in P0.4's "Done when" passes with the agent in place of the spike script.
- Restarting the agent leaves existing rules enforcing throughout and reconciles to the same state.
- Deleting a Sandbox removes its rules and listeners; a recycled interface name gets no stale rule.
- An unclaimed warm-pool pod has no egress.

## P1.6b Startup taint (Q38) and listener-port input rule

Also close the gap P1.8 found: the rule set drops traffic to listener ports only when it arrives on a Sandbox interface, so other pods, the node and other nodes can reach a Sandbox's Tunnel and DNS ports. Drop TCP and UDP to the listener port range from every non-Sandbox interface. The listeners keep their own peer checks either way.

### Startup taint

Sandbox nodes join with taint `boxe.dev/not-enforcing:NoSchedule` (kind: `nodeRegistration.taints` in the kind config; EKS: the node group). `boxe-node` removes it from its own node only after its first successful apply and health check, and puts it back if it ever finds the table missing or of the wrong shape. RBAC: `patch` on its own Node. Closes the window P1.6 found, in which a Sandbox on a fresh node runs unconfined, and makes rolling back a failed first install safe.

Done when: on a freshly created node no Sandbox is scheduled until the taint is removed; deleting the table on a running node brings the taint back and the agent rebuilds the table; a failed first install leaves the taint in place.

## P1.7 Node agent: Tunnel

Deliver: per-Sandbox listener; original-destination lookup; one mTLS HTTP/2 CONNECT stream to the gateway per Guest connection; key generation, certificate request and renewal at 90% of lifetime.

Done when:
- A Guest connection reaches a test gateway as a CONNECT carrying the right identity and original destination.
- The listener for Sandbox A can never present Sandbox B's certificate, shown by a test that swaps Sandboxes on one interface name.
- Renewal happens without dropping open tunnels; a refused renewal stops new tunnels for that Sandbox.
- Gateway unreachable means the Guest connection is reset.

## P1.8 Node agent: DNS relay

Deliver: per-Sandbox UDP and TCP listener; answers names covered by the Sandbox's policy by forwarding to the node's resolvers; NXDOMAIN otherwise; denied names emitted as decision events. Substrate's `internal/atunnel/dns` is the reference.

Done when:
- Covered names resolve; uncovered names get NXDOMAIN; zone transfers and non-`IN` queries are refused.
- A policy change is reflected within the cache window, and when policy cannot be determined the relay denies.
- Responses are validated against the query (transaction ID, question).
- Every DNS packet from the Guest reaches the relay, whatever its resolver configuration.

## P1.9 Egress gateway

Deliver: `boxe-egress` Deployment: Envoy bootstrap from the P0.6 finding; `cmd/boxe-certminter` (leaf certificates per server name, 15 minutes, from the MITM CA); `cmd/boxe-extproc` in egress mode, which authenticates the tunnel and applies `internal/policy`.

Done when:
- A tunnel is accepted only with a valid Sandbox Certificate whose Sandbox unique ID and pod unique ID match the live Sandbox; a certificate from a deleted or re-created Sandbox of the same name is refused.
- Inspect, Passthrough and Deny behave as architecture section 5 step 4 describes, including TLS with no server name.
- The `Host` or `:authority` of each inner request is checked against the policy and against the server name.
- The upstream is dialled by hostname; a Guest that connects to an attacker IP with an allowed server name reaches the real host.
- Policy unknown or `ext_proc` down means denied.

## P1.10 Trust bundle and base image

Deliver: the MITM root published as a ClusterTrustBundle; a sample `SandboxTemplate` mounting public roots plus that root and setting the trust variables from architecture section 7; a base image that installs the bundle into the system store and configures dockerd.

Done when, in a Guest from the sample template, `curl`, Python `requests`, Node `fetch`, `git clone` over HTTPS, `docker pull` and `docker build` with a network step all succeed against an Inspect host with no flags.

## P1.11 Decision log and metrics

Closed in P1.11 (`docs/findings/P1.11.md`). Known gaps were (seen in the first full-path run, `hack/smoke/`): no connect-stage events for accepted tunnels; no connection-stage events for inspected connections; one allowed inspected request with no event. Also from P1.9: `destination.port` missing on Envoy-written CONNECT-leg events, `request.query_present` missing, and a connection-stage event lost if `boxe-extproc` dies between an accepted CONNECT and the tunnel's first bytes.


Deliver: decision events from the gateway and relay per the contract; Prometheus metrics by decision and reason.

Done when every allow and deny in the phase gate suite produces exactly one event naming the Sandbox, rule, host and verdict.

## P1.G Gate: end-to-end suite

Deliver: `test/e2e` and `make e2e`, running workloads in Kata pods on the kind cluster.

Done when one run shows:
- Allowed Inspect, allowed Passthrough and denied hosts behave correctly from a Guest and from a nested Docker container.
- Two Sandboxes with different policies each get only their own.
- Changing a policy takes effect without restarting anything.
- Every confinement check from P0.4 still holds with the full stack deployed.
- No certificate, key or token is present anywhere in the Guest's filesystem, environment or process memory dump.
