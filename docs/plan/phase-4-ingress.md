# Phase 4: ingress and sandbox-to-sandbox

Outcome: every path into a Sandbox goes through the Ingress Gateway, default deny, with People, Services and other Sandboxes as Callers.

Read architecture section 8.

## P4.1 IngressPolicy API and engine

Deliver: `IngressPolicy` (`sandboxSelector`, rules of `ports` and `from`: `creator`, `groups`, `emails`, `spiffeIDs`, `sandboxes` by label); `internal/ingresspolicy`, pure.

Done when table tests cover: default deny; union across policies; each Caller kind; `creator` matching the stamped identity only; a Sandbox selector matching labels in the same namespace only.

## P4.2 Creator stamping

Deliver: admission that records the requesting user on a new Sandbox (or its claim, per the P0.3 finding) and forbids changing it.

Done when the creator of a claim made by user A is recorded as A, an update that alters it is refused, and a Sandbox created by a controller on a user's behalf still records the user.

## P4.3 Node agent: ingress delivery

Deliver: an mTLS listener on `boxe-node` that accepts only the Ingress Gateway's identity and proxies to a named Sandbox's port; the nftables accept rule for that socket.

Done when a request reaches the Guest's port only through this listener, a caller with any other certificate is refused, and every inbound check from P0.4 still holds.

## P4.4 Ingress gateway: Services and Sandboxes

Deliver: `boxe-ingress` Deployment (Envoy plus `boxe-extproc` in ingress mode); hostname scheme `<port>-<sandbox>.<namespace>.<ingress-domain>`; Service Callers by mTLS SPIFFE ID; Sandbox Callers by Sandbox Token.

Done when:
- A request is forwarded only if the target Sandbox's Ingress Rules allow that Caller on that port.
- Caller-supplied identity headers are stripped and one header naming the verified Caller is set.
- Tokens with the wrong audience, an expired token, and a token for a deleted Sandbox are refused.
- Unknown Sandbox, unknown port and policy unknown all return a denial without contacting any node.

## P4.4 notes from decisions D5 and D8

- Build a Service Caller only from an mTLS component certificate and a Sandbox Caller only from a Sandbox Token resolved to a live Sandbox; a Sandbox Certificate is never accepted as a Service.
- Deny Sandbox Callers and targets without an identity (`Unclaimed`, `Ambiguous`) before calling the engine; pass only the binding's selection labels.

## P4.5 Ingress gateway: People

From D6: pass the `email` claim through unchanged; `EmailVerified` is true only for JSON boolean `true`; document that on a provider without `email_verified` the `emails` kind matches nobody, and offer an install-level setting to declare an issuer's emails verified if needed.


Deliver: OIDC login for browsers (redirect flow with a session cookie scoped so one Sandbox's pages cannot read another's) and bearer tokens for CLIs, against a configurable issuer. The test cluster runs a small OIDC provider.

Done when a Person in an allowed group reaches the port, a Person outside it gets 403, an unauthenticated browser is redirected to login, and a cookie issued for Sandbox A's hostname is not sent to or accepted for Sandbox B's; and (D2) a claim created through the API server by OIDC user A is reachable by A through the gateway under `creator: {}` and not by B, which is the real check that the gateway's username claim and prefix match the API server's. Configuration: one issuer, `usernameClaim`, explicit `usernamePrefix`.

## P4.6 Sandbox Token effect; streaming and WebSockets

From D59 (phase 2): a Sandbox Token is never attached on TRACE or CONNECT; on a slot whose deciding rule carries `sandboxToken`, those methods are denied (403) before any mint, through the same check as header and SigV4 credentials.

From D67: a per-Sandbox token bucket at the Egress Gateway on *new* ingress-domain hostnames (not opened by that Sandbox within 15 minutes; repeat connections never limited), enforced before any upstream connection to `boxe-ingress` and without consulting whether the target exists; a refusal is a decision event with its own reason naming the Sandbox, plus a metric. Size it well under the ingress replica's 1/s, burst 64 (suggested start: burst 16, one new hostname per 10 s) and record the choice; state in the contract that it is per gateway replica and per Sandbox. When `boxe-ingress` refuses a cold hostname the Guest gets a retryable 503-class error with an event, identical whether or not the target exists.

From D52 (phase 2): the header the Sandbox Token effect owns (`boxe-sandbox-token`) goes on the reserved-header list, so no other credential effect can set it.


Deliver: `credential.sandboxToken` (`audience`) on egress rules; WebSocket upgrades allowed on both gateways with policy on the handshake.

Done when:
- A token is attached only on requests matching the rule, in the dedicated header, and never returned to the Guest.
- Server-sent events stream through both gateways for at least ten minutes without buffering.
- A WebSocket connection passes both gateways when its handshake is allowed and is refused when not.

## P4.2 follow-up (D4)

One e2e case: a claim against a template whose warm pool is empty or exhausted gets a Sandbox, its pod carries the claimer's stamp, and the Sandbox's own metadata has none; record in a finding whether agent-sandbox creates or adopts in that case.

## P4.G Gate

Done when `make e2e` shows (also, per D67: a Guest with a wildcard ingress-domain rule cycling hostnames is refused at the Egress Gateway with events naming it while `boxe_ingress_certs_refusals_total{reason="rate_limited"}` stays flat, and a second Sandbox meanwhile reaches a hostname that replica never certified; per D3, on the pinned agent-sandbox version and re-run on every upgrade: a claimed pod's stamp equals its claim's; it survives suspend and resume; an unclaimed warm pod has none; deleting a claim deletes its Sandbox, so no later claim inherits a stamp):
- Sandbox A calls Sandbox B over HTTPS and B sees A as the verified Caller; with B's rule removed the call is denied; with A's egress rule removed the name does not resolve.
- No direct pod-to-pod path between two Sandboxes exists on the same node or across nodes.
- A two-agent A2A exchange with streaming responses works between two Sandboxes.
- Shell access through the Kubernetes API still works and is governed by RBAC alone.
