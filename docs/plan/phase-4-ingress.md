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

## P4.5 Ingress gateway: People

Deliver: OIDC login for browsers (redirect flow with a session cookie scoped so one Sandbox's pages cannot read another's) and bearer tokens for CLIs, against a configurable issuer. The test cluster runs a small OIDC provider.

Done when a Person in an allowed group reaches the port, a Person outside it gets 403, an unauthenticated browser is redirected to login, and a cookie issued for Sandbox A's hostname is not sent to or accepted for Sandbox B's.

## P4.6 Sandbox Token effect; streaming and WebSockets

Deliver: `credential.sandboxToken` (`audience`) on egress rules; WebSocket upgrades allowed on both gateways with policy on the handshake.

Done when:
- A token is attached only on requests matching the rule, in the dedicated header, and never returned to the Guest.
- Server-sent events stream through both gateways for at least ten minutes without buffering.
- A WebSocket connection passes both gateways when its handshake is allowed and is refused when not.

## P4.G Gate

Done when `make e2e` shows:
- Sandbox A calls Sandbox B over HTTPS and B sees A as the verified Caller; with B's rule removed the call is denied; with A's egress rule removed the name does not resolve.
- No direct pod-to-pod path between two Sandboxes exists on the same node or across nodes.
- A two-agent A2A exchange with streaming responses works between two Sandboxes.
- Shell access through the Kubernetes API still works and is governed by RBAC alone.
