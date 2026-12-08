---
title: Expose a Sandbox port
weight: 4
description: Let people, services and other Sandboxes reach a port of a Sandbox through the Ingress Gateway, and decide who may with an IngressPolicy.
---

# Expose a Sandbox port

A Sandbox is reachable only through the Ingress Gateway, `boxe-ingress`. There is no other path in: not from other pods, not from other Sandboxes, not from the node. Shell and exec stay on the Kubernetes API under RBAC (`boxectl sandbox shell`).

Two things open a port, and both are needed:

1. **The Sandbox declares the port** in `spec.ports`. Only declared TCP ports can be reached.
2. **An `IngressPolicy` lets a Caller in** on that port. With none, nobody can reach it.

A Caller is one of three kinds:

| Caller | Authenticated by | Matched in an IngressPolicy by |
|---|---|---|
| A person | The organisation's OIDC login: a browser session, or a bearer token for CLIs | `creator`, `groups`, `emails` |
| A service | mTLS with its component certificate | `spiffeIDs` |
| Another Sandbox | A Sandbox Token the Egress Gateway attaches to its call | `sandboxes` |

## 1. Declare the port

A Sandbox's creator lists its ports, up to 16:

```shell
boxectl sandbox create b --class reviewer -n research --port 8080
```

or in YAML:

```yaml
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: Sandbox
metadata:
  name: b
  namespace: research
spec:
  className: reviewer
  ports: [8080]
```

The Guest's server must listen on that port and speak HTTP/1.1: the Ingress Gateway delivers each request to it as HTTP/1.1 (a Guest serving only h2c is not supported). Nothing listening yet gives Callers `502 delivery_failed`.

Declaring a port makes it reachable in principle only. Note the consequence for broad policies: an `IngressPolicy` that selects many Sandboxes opens its ports on every one of them whose creator declared that port. To open a port only on some Sandboxes, select them narrowly, for example by `boxe.dev/class`.

## 2. Find the hostname

Each declared port has its own hostname:

```text
<port>-<sandbox>.<namespace>.<ingress-domain>
```

Port 8080 of Sandbox `b` in `research`, with the default ingress domain, is `https://8080-b.research.sandboxes.internal/`. The URL's own port is always 443; the port in the hostname is the Sandbox's. `boxectl sandbox get b -n research` prints the hostnames and the policies that open each port; they are also in the Sandbox's `status.hostnames`.

- The ingress domain is per install (`ingressDomain` in `boxe-install`). DNS for it is the install's job: see [DNS for the ingress domain](../install.md#dns-for-the-ingress-domain).
- The gateway mints a TLS certificate per hostname from the ingress serving CA, which is name-constrained to the ingress domain. Callers trust it through ClusterTrustBundle signer `boxe.dev/ingress-serving`.
- A Sandbox whose name is too long for `<port>-<sandbox>` to fit in one 63-character DNS label has no hostname for that port.
- An agent-sandbox Sandbox an admin created directly, without a claim, has the hostname `<port>-<name>.direct.<namespace>.<ingress-domain>`.

## 3. Write an IngressPolicy

An `IngressPolicy` selects Sandboxes by their `boxe.dev/` labels in its own namespace, and lists which Callers may reach which ports:

```yaml
apiVersion: boxe.boxeai.github.io/v1alpha1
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
    - creator: {}                                        # whoever created the Sandbox
    - groups: [research-team]                            # OIDC group
    - sandboxes: {matchLabels: {boxe.dev/profile: coding}}
  - ports: [9000]
    from:
    - spiffeIDs: ["spiffe://boxe.local/ns/ci/sa/runner"]  # a service
```

| `from` entry | Matches | Comparison |
|---|---|---|
| `creator: {}` | The person whose username equals the Sandbox's creator stamp | Exact; matches nobody when either is empty |
| `groups: [...]` | A person in any listed group | Exact, case-sensitive |
| `emails: [...]` | A person whose email is listed and verified | Exact, case-sensitive |
| `spiffeIDs: [...]` | A service with one of these component SPIFFE IDs, `spiffe://<trust-domain>/ns/<ns>/sa/<sa>` | Exact |
| `sandboxes: {selector}` | A calling Sandbox **in the policy's namespace** whose `boxe.dev/` labels match. `{}` matches every Sandbox of the namespace | Label selector |

- **Default deny.** A Sandbox no valid policy selects is reachable by nobody.
- **Union.** A Sandbox's Ingress Rules are the union of every policy that selects it. Rules only allow, so they never conflict.
- **One kind per entry.** A Sandbox is never matched by SPIFFE ID, group, email or creator, and a Sandbox in another namespace is never matched at all. A service is never the creator.
- **Invalid policies allow nothing.** `boxe-controller` writes `Accepted`: `True`, or `False` with reason `Invalid`.

The creator stamp is the annotation `boxe.dev/creator`, the API server's username of whoever created the Sandbox, set at admission and impossible to forge or change. When a platform creates Sandboxes with its own identity, the stamp names the platform.

[`examples/ingress-policies/people-and-services.yaml`](../../examples/ingress-policies/people-and-services.yaml) is a complete policy of this shape: on port 8080 the creator, the group `research-team` and the service `spiffe://boxe.local/ns/tools/sa/dashboard`; on port 9090 the creator only.

Test an IngressPolicy offline, with the Ingress Gateway's own decision code, before applying it. A test file names the Sandbox being called and the calls that must be allowed and denied; [`people-and-services.tests.yaml`](../../examples/ingress-policies/people-and-services.tests.yaml) tests the example above:

```yaml
policies: [people-and-services.yaml]
namespace: research
ingress:
- target: {name: app-1, labels: {boxe.dev/profile: web-app}, creator: alice}
  allow:
  - {port: 8080, person: {username: alice}}
  - {port: 8080, service: "spiffe://boxe.local/ns/tools/sa/dashboard"}
  deny:
  - {port: 9090, person: {username: bob, groups: [research-team]}}
```

```shell
boxectl test people-and-services.tests.yaml
boxectl lint --fail-on warning -f people-and-services.yaml
```

The [boxectl reference](../reference/boxectl.md#ingresspolicy-test-files) has every field. `boxectl lint` reports what a cluster would refuse, selectors that match nothing, and from entries that admit nobody another entry does not already admit. `boxectl explain` decides one call and says why, entry by entry:

```shell
boxectl explain -f people-and-services.yaml -n research -l boxe.dev/profile=web-app --creator alice --person bob --groups research-team INGRESS 9090
```

Then check it against the API server, and read its condition once applied:

```shell
kubectl apply --dry-run=server -f ingress-policy.yaml
kubectl apply -f ingress-policy.yaml
kubectl -n research get ingresspolicy
```

## People

People are on when an admin has configured the install's OIDC issuer: the same issuer the API server trusts, with the same username claim and prefix ([OIDC for people](../install.md#oidc-for-people)). The gateway derives a person's username exactly as the API server would, so it can be compared with the creator stamp: `creator: {}` lets in the person who ran `boxectl sandbox create`.

**In a browser**, open the hostname. With no session, the gateway redirects to the organisation's login through one login host, `login.<ingress-domain>`, then back to the hostname, where it sets a session cookie, `__Host-boxe-session`:

- The cookie is host-only and bound to that one hostname. Another Sandbox, or another port of the same Sandbox, needs its own login. A cookie copied to another hostname is refused.
- It lasts 30 minutes by default and never past the ID token's expiry. Groups and username are read at login, so a session is as stale as its age.
- A browser navigation with an expired or invalid cookie gets the login again.

**From a CLI**, send a bearer token from the same issuer (an ID token for the gateway's client, or a JWT access token for an audience the install accepts):

```shell
curl --cacert ingress-ca.pem -H "Authorization: Bearer $TOKEN" \
  https://8080-b.research.sandboxes.internal/
```

`ingress-ca.pem` is the ingress serving CA's root, from ClusterTrustBundle `boxe.dev:ingress-serving:primary`.

A person's credential never reaches the Guest: the gateway removes the bearer token it authenticated with and its own cookies before forwarding. Any other `Authorization` or `Cookie` belongs to the Caller's application and passes unchanged.

## Services

A pod outside any Sandbox authenticates with its component certificate, a projected `podCertificate` volume from signer `boxe.dev/component-identity`. Its SPIFFE ID is `spiffe://<trust-domain>/ns/<namespace>/sa/<service account>`, which an `IngressPolicy` names in `spiffeIDs`:

```yaml
spec:
  serviceAccountName: runner
  containers:
  - name: main
    volumeMounts: [{name: boxe, mountPath: /var/run/boxe, readOnly: true}]
  volumes:
  - name: boxe
    projected:
      sources:
      - podCertificate:
          signerName: boxe.dev/component-identity
          keyType: ECDSAP256
          credentialBundlePath: credentialbundle.pem
      - clusterTrustBundle:
          signerName: boxe.dev/ingress-serving
          labelSelector: {}
          path: ingress-ca.pem
```

```shell
curl --cert /var/run/boxe/credentialbundle.pem --cacert /var/run/boxe/ingress-ca.pem \
  https://9000-b.research.sandboxes.internal/
```

The client certificate must chain to the component trust bundle, or the TLS handshake fails. Sandboxes never get a component certificate.

## Other Sandboxes

A Sandbox calls another through its own Egress Gateway, never directly. Two halves are needed, one per side:

- the **caller's `EgressPolicy`** has an `https` rule for the target's hostname with the effect `sandboxToken`, so the Egress Gateway attaches a Sandbox Token naming the caller;
- the **target's `IngressPolicy`** admits the caller with a `sandboxes:` entry.

### Walkthrough: A calls B

Sandbox `a` (class `reviewer-client`, whose labels include `boxe.dev/profile: reviewer-client`) calls the review API on port 8080 of Sandbox `b` (class `reviewer`, labels include `boxe.dev/profile: reviewer`), both in `research`.

**1. B declares the port** and runs its server on it:

```shell
boxectl sandbox create b --class reviewer -n research --port 8080
```

**2. B's Team admits the callers**, with [`examples/ingress-policies/sandbox-to-sandbox.yaml`](../../examples/ingress-policies/sandbox-to-sandbox.yaml):

```yaml
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: IngressPolicy
metadata:
  name: reviewer
  namespace: research
spec:
  sandboxSelector:
    matchLabels: {boxe.dev/profile: reviewer}
  rules:
  - ports: [8080]
    from:
    - sandboxes: {matchLabels: {boxe.dev/profile: reviewer-client}}
    - creator: {}
```

**3. A's Team lets A ask**, with [`examples/egress-policies/sandbox-to-sandbox.yaml`](../../examples/egress-policies/sandbox-to-sandbox.yaml):

```yaml
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: EgressPolicy
metadata:
  name: reviewer-client
  namespace: research
spec:
  sandboxSelector:
    matchLabels: {boxe.dev/profile: reviewer-client}
  rules:
  - https:
      hosts: ["*.research.sandboxes.internal"]
      routes:
      - methods: [POST]
        paths: [/v1/review]
      - methods: [GET]
        paths: [/healthz]
      effects:
        sandboxToken: {audience: boxe-ingress}
```

Test the caller's half offline like any EgressPolicy: `boxectl test examples/egress-policies/sandbox-to-sandbox.tests.yaml`. `boxectl` decides with the default ingress domain, `sandboxes.internal`.

**4. A calls B** by hostname, on port 443, as any HTTPS URL:

```shell
boxectl sandbox exec a -n research -- \
  curl -s https://8080-b.research.sandboxes.internal/v1/review -d '{"diff": "..."}'
```

What happens:

1. A's DNS relay answers the name, because A's policy covers it. The cluster's DNS must answer for the ingress domain.
2. A's Tunnel carries the connection to the Egress Gateway under A's Sandbox Certificate.
3. The Egress Gateway applies A's policy, removes any `boxe-sandbox-token` header A sent, gets a Sandbox Token naming A from `boxe-identity`, attaches it, and sends the request to `boxe-ingress`, whatever the name resolves to.
4. `boxe-ingress` verifies the token, checks that A is still the live Sandbox it names, and checks B's Ingress Rules for A on port 8080.
5. `boxe-node` on B's node checks B's identity and port again and delivers the request to B's port 8080.

B's application receives the request with the header `boxe-caller: kind=sandbox, spiffe-id="spiffe://boxe.local/ns/research/sandbox/a", sandbox-uid="..."`.

The rules of the `sandboxToken` effect:

- The audience must be the install's `ingressAudience` (`boxe-ingress` by default); any other value makes the policy `Invalid`.
- Every host must be in the ingress domain. A wildcard covers one label, so `*.research.sandboxes.internal` reaches every port of every claimed Sandbox in `research`, and never a directly created Sandbox's `.direct.` hostname, which needs its own pattern.
- The ingress domain is reserved: any other rule naming a host in it is `Invalid`, and `*` never matches a name in it. A Guest reaches another Sandbox only through a `sandboxToken` rule.
- The calling Sandbox and the target must be in the same namespace: `sandboxes:` never matches a Sandbox of another namespace.
- The Guest never sees the token. `TRACE` and `CONNECT` never get one.

What A can get back:

| A gets | Means |
|---|---|
| NXDOMAIN | A's policy does not cover the hostname |
| `403 route_not_matched` | A's policy covers the host but not the method and path |
| `403 not_allowed` | `boxe-ingress` refused: B does not exist, or B's policies do not admit A. A cannot tell which |
| `429 ingress_rate_limited` | A opened too many new ingress hostnames: 16 at once, then one every 10 seconds, per Egress Gateway replica |
| `503 ingress_unavailable` | The Egress Gateway could not reach `boxe-ingress`, or its handshake was refused |

### A2A between agents

A2A is HTTP with server-sent events, which both gateways pass. [`examples/egress-policies/a2a-caller.yaml`](../../examples/egress-policies/a2a-caller.yaml) lets Sandboxes labelled `boxe.dev/profile: a2a` fetch other agents' cards (`GET /.well-known/agent.json`, `/.well-known/agent-card.json`) and send JSON-RPC (`POST /`, `/a2a`), with a Sandbox Token. Each target agent needs an `IngressPolicy` admitting those Sandboxes on its A2A port, as in step 2.

## What the Guest receives

- The request, as HTTP/1.1, from the node's address. The TCP peer is never the Caller.
- **`boxe-caller`**, exactly once, set by the gateway: an RFC 8941 dictionary naming the verified Caller.

  | Caller | Value |
  |---|---|
  | Person | `kind=person, issuer="https://idp.example.com", subject="alice-id", username="oidc:alice@example.com", email="alice@example.com", email-verified=?1, groups=("team-a" "research")` |
  | Service | `kind=service, spiffe-id="spiffe://boxe.local/ns/ci/sa/runner"` |
  | Sandbox | `kind=sandbox, spiffe-id="spiffe://boxe.local/ns/research/sandbox/a", sandbox-uid="7307c1a2-..."` |

  For a person, `username` is present only when it could be derived, `email` and `email-verified` only with an email. Members may be added later; ignore members you do not know.
- **Removed before forwarding:** every header starting with `boxe-` or `x-boxe-` (so every `boxe-` header the Guest sees is the gateway's), and the identity headers other proxies use (`x-forwarded-user`, `x-forwarded-email`, `x-forwarded-client-cert`, `x-remote-*`, `remote-user`, `x-jwt-payload` and the like). `x-request-id` is the gateway's.

An application in the Guest that makes its own access decisions should trust `boxe-caller` and nothing else; it can, because nothing but the gateway reaches its port.

## When a Caller is refused

Before admission, every refusal looks the same to the Caller. For a well-formed hostname and an authenticated Caller, a Sandbox that does not exist, has no identity, has no policy, has an invalid policy, or does not admit this Caller all give the same answer:

```text
HTTP/1.1 403 Forbidden
boxe-deny-reason: not_allowed

not_allowed
```

So a Caller learns nothing about Sandboxes it may not reach. The precise reason (`sandbox_not_found`, `no_ingress_policy`, `caller_not_allowed`, `ingress_policy_invalid`, ...) is in the decision event, joined by the response's `x-request-id`; see [Operations](operations.md). One exception: a person refused by their own Sandbox (their username equals its creator stamp) gets the precise policy reason, so creators can see why.

The other answers:

| Caller gets | Means |
|---|---|
| `302` to the login | A browser with no session (People configured) |
| `401` | The Caller is not authenticated: no credential, an invalid or expired token or session, or two credentials at once |
| `404 host_unknown` | The hostname is not of the scheme |
| `421 host_sni_mismatch` | The request's `Host` differs from the TLS server name |
| `403 port_not_exposed` | Admitted, but the Sandbox does not declare that port |
| `502 delivery_failed` | Admitted, but the node could not deliver: nothing listening, or the node refused |
| `503` | The gateway cannot decide now (`policy_unknown`, `identity_state_unknown`, `oidc_unavailable`, ...): it fails closed |

## Streams

- **WebSockets** work over HTTP/1.1: the handshake is one request, decided like any other (routes, token, Ingress Rules), and the upgraded stream is one delivery. HTTP/2 WebSockets (extended CONNECT) are not supported.
- **Server-sent events** and other streamed responses are not buffered by either gateway.
- A quiet stream is cut after 3600 seconds idle. There is no overall time limit.
- Each forwarded request is its own delivery: a Caller's keep-alive connection is not mirrored to the Guest.

## Residual risks

- **The ingress domain is one browser site.** Every ingress hostname shares one registrable domain, so a page served by Sandbox A can make a person's browser send a same-site request to Sandbox B, and `SameSite=Lax` lets B's session cookie go with it: cross-site request forgery against B's application. Reading the answer still needs B's CORS consent, and host-only cookies keep A's pages from reading B's cookie. Applications in Sandboxes that act on a person's behalf should check a CSRF token or the `Origin` header. Do not put Sandboxes whose creators must be protected from each other's pages under one ingress domain.
- **Creators choose the ports.** A policy that selects many Sandboxes opens a port on each one whose creator declared it.
- **Sessions are as stale as their age.** Removing a person from a group takes effect at their next login, at most the session lifetime later.
- **Sandbox Tokens cannot be revoked,** but the gateway checks on every request that the calling Sandbox still exists with the same UID, so a token does not outlive its Sandbox there.

## Reference

- [IngressPolicy API](../reference/ingresspolicy.md): every field and its validation.
- [Sandbox API](../reference/sandbox.md): `spec.ports` and `status.hostnames`.
- [Decision events](../reference/decision-events.md): the `ingress` and `delivery` stages and every reason.
- [Security](../security.md): the threat model and how each guarantee is tested.
