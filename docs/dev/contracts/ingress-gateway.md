---
title: Ingress gateway
weight: 13
description: Hostnames, Caller authentication, the checks and refusals of boxe-ingress, and the boxe-caller header the Guest receives.
---

# Ingress gateway

What a Caller sends to reach a Sandbox's port through `boxe-ingress`, how it is authenticated, what the Guest receives, and every refusal.

| Side | Who | Role |
|---|---|---|
| Client | A Caller: a Person (a browser with the gateway's session cookie, or a CLI with a bearer token from the install's OIDC issuer), a Service (a pod with a component certificate) or another Sandbox (through the Egress Gateway, which attaches its Sandbox Token) | Sends HTTPS to the Sandbox's hostname |
| Server | `boxe-ingress` (`deploy/charts/boxe/templates/boxe-ingress.yaml`): Envoy, with `boxe-ingress-extproc run` as its `ext_proc` and `boxe-ingress-extproc certs` as its certificate minter (`boxe-ingress-extproc init`, in Job `boxe-ingress-init`, creates the serving CA and the session key) | Authenticates, decides ([ingress decision](ingress-decision.md)), delivers ([ingress delivery](ingress-delivery.md)) |
| Receiver | The Guest's server on the Sandbox port | Gets the request with one verified-Caller header |

Code: `internal/ingress`, `internal/personauth` (People), `cmd/boxe-ingress-extproc`.

## Hostnames

| Sandbox | Hostname |
|---|---|
| Claimed (`spiffe://<td>/ns/<ns>/sandbox/<claim>`) | `<port>-<claim>.<namespace>.<ingress-domain>` |
| Direct (`spiffe://<td>/ns/<ns>/direct/<name>`) | `<port>-<name>.direct.<namespace>.<ingress-domain>` |

- `<sandbox>` is the Sandbox's identity name ([sandbox binding](sandbox-binding.md#result)): the claim's name for a Claimed Sandbox, the Sandbox's own name for a Direct one. It is the last segment of its SPIFFE ID, and the `direct` label plays the part of the SPIFFE ID's `/direct/` segment.
- **No collisions.** Within a namespace, claim names are unique and Sandbox names are unique; a claim and a directly created Sandbox may share a name, but their hostnames have a different number of labels, so they never share one. A namespace called `direct` is not ambiguous either: `8080-x.direct.<domain>` is claim `x` in namespace `direct`, `8080-x.direct.direct.<domain>` is Direct Sandbox `x` in it. A generated Sandbox name of a claimed Sandbox (`coding-dcxp8`) is never a hostname; a warm-pool Sandbox with no claim has no hostname that reaches it (refused `sandbox_not_claimed`).
- `<port>` is decimal 1–65535 without leading zeros; the label `<port>-<sandbox>` must be a DNS label (at most 63 characters), and `<sandbox>` a DNS-1123 label. A boxe Sandbox's name is always a DNS label of at most 63 characters (the CRD enforces it), and its claim has the same name, so it is a Claimed Sandbox with a hostname unless `<port>-<name>` passes 63 characters. A `SandboxClaim` or agent-sandbox Sandbox written directly may have a name with a dot, or one too long for the label; it then has no hostname.
- Hostnames compare case-insensitively. A trailing dot, extra labels or anything else outside the two forms is not a hostname of the scheme.
- `<ingress-domain>` is per install (`--ingress-domain`, default `sandboxes.internal`). DNS for it, pointing at the `boxe-ingress` Service, is the install's business (in-cluster Callers in the e2e suite dial the Service and send the hostname as SNI and `Host`).

The port in the hostname is the Sandbox port. The port of the URL (`:443`) only reaches the gateway.

## Transport and certificates

| Item | Value |
|---|---|
| Address | Service `boxe-ingress.<install-ns>.svc`, port 443 (Envoy `:8443`), two replicas |
| TLS | 1.2 or 1.3. ALPN `h2` and `http/1.1`. Session resumption off (every handshake is full) |
| SNI | Required, and must be a hostname of the scheme: the gateway mints its leaf for exactly that name. Without one, or with any other, the handshake fails |
| Server certificate | One leaf per hostname, minted on demand (Envoy's on-demand certificate selector, delta SDS from `boxe-ingress-extproc certs`): P-256, 15 minutes, `serverAuth`, DNS SAN the hostname. Issued by the **ingress serving CA**, Secret `boxe-ingress-serving-ca`, created by Job `boxe-ingress-init` (never overwritten) and published as ClusterTrustBundle `boxe.dev:ingress-serving:primary`, signer `boxe.dev/ingress-serving`. Callers trust it with a `clusterTrustBundle` projection of that signer. The CA's root is **name-constrained** to the ingress domain (below). Minting is bounded (below) |
| Client certificate | Optional. If presented it must chain to the component trust bundle (signer `boxe.dev/component-identity`) or the handshake fails: a Sandbox Certificate, or any other CA's certificate, never gets as far as HTTP |
| `Host` / `:authority` | Its host part must equal the SNI (`421`, `host_sni_mismatch`), so a connection made for one Sandbox never carries a request for another (HTTP/2 coalescing included) |

Why a leaf per hostname and not a wildcard: a certificate wildcard covers exactly one label, and the scheme has two (`<port>-<sandbox>` and `<namespace>`) or three below the domain, so `*.<ingress-domain>` matches no hostname of it, and per-namespace wildcards (`*.<ns>.<domain>`, `*.direct.<ns>.<domain>`) would need a certificate per namespace anyway. The minter certifies a name by its syntax alone, never by whether the Sandbox exists, so a TLS handshake reveals nothing about Sandboxes.

### Serving CA name constraint

cert-manager issues the root (`Certificate` `boxe-ingress-serving-ca`, from the chart's `settings.ingressDomain`) with a critical X.509 Name Constraints extension: the only permitted DNS subtree is `<ingress-domain>` (the domain and every name under it), and all of `0.0.0.0/0` and `::/0` are excluded. A leaf the CA signs for any other name or for an IP address fails verification in every client that enforces constraints on trust anchors (Go, OpenSSL, BoringSSL; RFC 5280 leaves it optional for trust anchors, so a Caller on another TLS stack should check). Trusting the bundle therefore never lets the serving CA vouch for a host outside the ingress domain, even if its key leaks.

A root without exactly these constraints is refused twice:

| Who | With an unconstrained active CA |
|---|---|
| `boxe-ca rotate` | Leaves the pool as it is and fails, naming the CA and the domain; the new root is never trusted or used |
| `certs` | Refuses to start; if a reloaded pool is unconstrained, refuses every mint (`ca_unconstrained`) and reports not ready |

`--allow-unconstrained-ca` on `certs` overrides this (logged as a warning); it is for a deliberate, temporary exception, not the default. The CA rotates like every boxe CA ([operations](../../guides/operations.md#rotation)): a new root is in ClusterTrustBundle `boxe.dev:ingress-serving:primary` for 24 hours before it signs, the time Callers outside the cluster have to install it, and the old root stays for 30 minutes after, longer than any leaf it signed.

### Minting limits

Per replica, in `boxe-ingress-extproc certs` (`internal/certminter`):

| Item | Value |
|---|---|
| Live leaves | At most `--max-leaves` (default 1024) names hold an unexpired leaf. Past it a **new** name is refused (`cap_reached`): no leaf is evicted, because Envoy keeps every leaf it was served until its resource TTL whatever the minter forgets, so eviction would not bound Envoy's memory and would let a flood push out hostnames in use |
| New names | Token bucket, `--new-name-rate` (default 1/s) and `--new-name-burst` (default 64). Past it: `rate_limited`. The defaults admit at most 64 + 1 × 900 = 964 names per leaf lifetime, under the cap. Each live leaf holds one SDS stream open to the minter; refused names hold none |
| Renewals and hits | A name that still holds a live leaf is not a new name: a cache hit, or a re-mint once two thirds of the leaf's life remain no longer, is never rate limited or capped |
| Concurrency | No lock is held across key generation or signing; mints of different names run in parallel, requests for the same name share one mint, and each name on an SDS stream is answered as soon as it is ready. Leaves signed within an hour share one P-256 serving key (rotated hourly), so a mint is one signature |
| Cache | Map plus list in mint order: O(1) lookup; expired leaves dropped from the old end |
| Refused name | Envoy is sent the name as removed and fails that handshake. Refusals a Caller can cause at will (`not_dns_name`, `not_allowed`, `rate_limited`, `cap_reached`) are counted, logged only at debug |

`certs` serves `:9092/metrics`: `boxe_ingress_certs_mints_total`, `boxe_ingress_certs_cache_hits_total`, `boxe_ingress_certs_refusals_total{reason}` (`not_dns_name`, `not_allowed`, `rate_limited`, `cap_reached`, `no_ca`, `ca_unconstrained`, `error`) and `boxe_ingress_certs_live_leaves`.

The limits are existence-blind, like the name filter: they cannot prefer hostnames of live Sandboxes without telling an unauthenticated client which exist. So while a flood keeps the new-name bucket empty, a hostname **not yet seen** by that replica (or idle past its leaf's expiry) can be refused like any junk name and its Caller must retry; hostnames in use keep their leaves and renewals. When the flood stops, a new name succeeds within `1/rate` seconds.

## Callers

Each request is authenticated by exactly one credential. The gateway's credentials are a client certificate, a `boxe-sandbox-token` header, its own session cookie `__Host-boxe-session` (only with People configured), and a bearer token in `Authorization`, the last only when none of the other three is present. Two of the first three is a refusal (`caller_ambiguous`), never resolved by precedence. With a certificate, a Sandbox Token or a session cookie, `Authorization` belongs to the Caller's application and passes unchanged, whatever it holds (an issuer's token included); every `Cookie` except the gateway's two passes unchanged too.

| Caller | Credential | Verified | Becomes |
|---|---|---|---|
| Service | The TLS client certificate | Chains to the component trust bundle (again, in the `ext_proc`, from the leaf Envoy verified), valid now, `clientAuth`, and its one URI SAN is exactly `spiffe://<td>/ns/<namespace>/sa/<service-account>` of this trust domain | `Caller.Service{SPIFFEID}` |
| Sandbox | Header `boxe-sandbox-token`, exactly once: a [Sandbox Token](sandbox-token.md) | See below | `Caller.Sandbox{...}` from the live Sandbox |
| Person | The gateway's session cookie `__Host-boxe-session`, or `Authorization: Bearer <token>` when no other credential is present | See [People](#people) | `Caller.Person{...}`, the username derived as the API server would |

A Sandbox Token is accepted when, in order:

1. The issuer's keys are loaded: the gateway fetches `<issuer>/.well-known/openid-configuration` over HTTPS (server certificate verified against the issuer serving CA's ClusterTrustBundle, signer `boxe.dev/token-issuer`), checks its `issuer`, then fetches `jwks_uri` (which must be under the issuer). It refreshes every 60 s and, at most every 10 s, when a token names an unknown `kid`; a failed fetch keeps the last good set. None ever loaded: `503`, `token_keys_unavailable`.
2. `sandboxtoken.Verify`: `typ` `JWT`, `alg` RS256, a known `kid`, the signature, `iss` the configured issuer (`--token-issuer`), `nbf <= now < exp`, lifetime 5–60 minutes, required claims. Expired: `token_expired`. **Audience** `boxe-ingress` exactly (`--token-audience`): otherwise `token_wrong_audience`. Anything else: `token_invalid`.
3. `sub` is a Sandbox SPIFFE ID of this trust domain, its namespace equals the `sandbox.boxe.dev` claim's, and it names the claim (`/sandbox/<claimName>`, with a `claimUID`) or the Sandbox (`/direct/<sandboxName>`, no claim). Otherwise `token_invalid`.
4. The live Sandbox `namespace/sandboxName` exists (`caller_sandbox_not_found`: deleted) with the token's `sandboxUID` (`caller_sandbox_uid_mismatch`: re-created under the same name); its pod's [binding](sandbox-binding.md) is `Claimed` or `Direct` and active (`caller_sandbox_no_identity`), with the token's SPIFFE ID and claim UID (`caller_sandbox_uid_mismatch`: the claim was re-created). The Caller's labels are that binding's selection labels.

Since a token cannot be revoked ([Sandbox Token](sandbox-token.md#known-limitations)), step 4 is what stops a token outliving its Sandbox. The Egress Gateway must strip any `boxe-sandbox-token` the Guest sends and attach its own; the Ingress Gateway never forwards one.

## Sandbox Callers through the Egress Gateway

A Guest reaches another Sandbox only through its own Egress Gateway. Code: `internal/policy/ingress.go`, `internal/egress/sandboxtoken.go`, `internal/egress/ingresslimit.go`.

**The rule.** An `https` rule with `effects.sandboxToken: {audience}`:

```yaml
- https:
    hosts: [8080-b.research.sandboxes.internal, "*.direct.research.sandboxes.internal"]
    effects: {sandboxToken: {audience: boxe-ingress}}
```

- `audience` must equal the install's ingress audience (`--ingress-audience` on `boxe-extproc`, `boxe-controller` and `boxe-node`, equal to this gateway's `--token-audience`; all come from `boxe-install` `ingressAudience`); any other value makes the policy `Invalid`.
- Every host pattern must lie in the ingress domain (`--ingress-domain`, equal to this gateway's): an exact name at least two labels below it, or `*.<parent>` with `<parent>` at least one label below it. A wildcard covers one label, so `*.<ns>.<domain>` reaches claimed Sandboxes only; Direct Sandboxes need `*.direct.<ns>.<domain>` or their exact names.
- The ingress domain is reserved: any other rule (no effects, other effects such as a `sandboxJwt`, `http`, `tlsPassthrough`) naming a pattern in it is `Invalid`, and `*` never matches a name in it, on any leg and in DNS. So an ingress hostname is reached through a `sandboxToken` rule or not at all, and never by passthrough.
- `sandboxToken` is an effect like the others, and never combines with another on one rule. Effect conflicts between policies apply to it; in Audit mode no token is attached to a would-deny request; `TRACE` and `CONNECT` on its hosts are refused (`route_not_matched`) before anything is minted. `boxe-sandbox-token` is reserved: no `replaceHeaders` entry may name it.

**On every request** the Egress Gateway forwards, to every destination and leg, any `boxe-sandbox-token` the Guest sent is removed (the ext_proc's mutation, and again on every route but the ingress one). On a request a `sandboxToken` rule allows, in order:

1. The host must be a hostname of the scheme (`ingress.ParseHost`, syntax only): else `403 ingress_host_invalid`.
2. **New-hostname limit**, per Sandbox (by Sandbox UID) and **per gateway replica**: a token bucket of **16**, refilled at **one new hostname per 10 s** (`--ingress-new-host-burst`, `--ingress-new-host-rate`). A hostname is new when this Sandbox has not opened it on this replica in the last 15 minutes (each use refreshes it, so a hostname in use is never new); repeats spend nothing. Past it: `429 ingress_rate_limited`, `Retry-After: 10`, an event naming the Sandbox, `boxe_egress_ingress_hosts_total{result="rate_limited"}`; nothing is minted and no connection to this gateway is made, and whether the target exists is never asked. At most 16 + 0.1 × 900 = 106 new names per Sandbox per 15 minutes per egress replica, against this gateway's 964 per replica.
3. **The token**, minted by `boxe-identity` (`MintSandboxToken`, audience the rule's, lifetime 15 minutes) for the Sandbox named by the tunnel's verified Sandbox Certificate, and cached in memory by Sandbox UID, SPIFFE ID, claim UID and audience until 2 minutes before it expires. Successes only: every refusal denies (403 `credential_refused` for `NOT_FOUND`, `ABORTED`, `FAILED_PRECONDITION`, for example `POD_NOT_RUNNING`; 503 `credential_unavailable` otherwise) and the next request asks again. A token naming another identity than asked is discarded (503, `TOKEN_IDENTITY_MISMATCH`).
4. It is set as `boxe-sandbox-token`, exactly once, and the request goes to this gateway's Service (`boxe-ingress.<install-ns>.svc:443`, cluster `egress_ingress`), whatever the hostname resolves to: TLS with the hostname as SNI and its SAN checked, trusting only the ingress serving CA (ClusterTrustBundle signer `boxe.dev/ingress-serving`), HTTP/1.1, and **no client certificate** (the token is the only credential, so a lost token fails as `caller_unauthenticated`).

The token never reaches the Guest: not in a response (this gateway does not echo it), not in the target's request (removed with every `boxe-` header), not in events, logs or metrics. When this gateway cannot be reached or refuses the handshake (for example a cold hostname its minter will not certify yet), the calling Guest gets `503 ingress_unavailable` with an event (`stage: request`, written by Envoy), the same whether or not the target exists.

**DNS.** The calling Guest's DNS relay answers an ingress hostname only when its policy has a `sandboxToken` rule covering it; what the name resolves to is the install's business (the e2e suite points the zone at this gateway's Service), since the Egress Gateway never dials it.

**Streams.** WebSocket upgrades (HTTP/1.1) pass both gateways: the handshake is one request, decided like any other (routes, token, Ingress Rules), and the upgraded stream is one delivery CONNECT. Server-sent events and other streamed responses are not buffered by either gateway (response processing is off in both `ext_proc`s, route timeouts are `0s`). A quiet stream is cut only by the one idle limit, 3600 s (the Tunnel's CONNECT leg has the same).

## People

Configured per install on `boxe-ingress-extproc run` (`--oidc-*`, below); without `--oidc-issuer` People are off and a request with no certificate and no Sandbox Token is `401 caller_unauthenticated`. Code: `internal/personauth`.

| Flag | Meaning |
|---|---|
| `--oidc-issuer` | The one issuer, `https://`: the API server's issuer for the same People. Discovery is fetched at start and retried every 5 s; until it loads every Person is `503 oidc_unavailable` (Services and Sandboxes are unaffected, and readiness does not wait for it). Keys are fetched from its `jwks_uri` and refetched on an unknown `kid` |
| `--oidc-client-id`, `--oidc-client-secret-file` | The gateway's client at the issuer (browser login); an ID token from the login must name the client ID in `aud` |
| `--oidc-audiences` | A bearer token's `aud` must contain one of these (default: the client ID). An ID token (client ID) or a JWT access token for a CLI audience |
| `--oidc-ca` | CA bundle for the issuer's HTTPS certificate |
| `--oidc-username-claim`, `--oidc-username-prefix` | The API server's `claimMappings.username` `claim` and `prefix`. Both required, the prefix given explicitly (`""` for none; never defaulted, so `<issuer>#` is written out); a prefix starting with `system:` is refused at start |
| `--oidc-groups-claim` | Groups for `groups:` entries, an array of strings or one string, compared as written (no prefix) |
| `--oidc-emails-verified` | The install-level setting for an issuer that never sends `email_verified`: its emails count as verified when the claim is absent |
| `--oidc-scopes` | Requested at login (default `openid,email,profile`; `openid` always) |
| `--login-host` | The login host (default `login.<ingress-domain>`, and it must be under that domain); `https://<it>/callback` is the one redirect URI to register at the issuer. Also passed to `certs`, which then certifies that name |
| `--session-key` | 32 bytes from Secret `boxe-ingress-session-key` (created by Job `boxe-ingress-init`, never overwritten; mounted only by the extproc container). Seals state, tickets and session cookies (AES-256-GCM, bound to purpose and hostname). Shared by the replicas. The Secret's `next` and `previous` keys, when present, open values but never seal them; the files are re-read every 30 seconds, so `boxe-ingress-extproc session-key add`, `activate` and `retire` rotate the key with no restart and no one logged out |
| `--session-ttl` | Session cookie lifetime, default 30 minutes, never past the ID token's `exp` |

### Username and claims

From a verified token: `Issuer` and `Subject` are `iss` and `sub`. `Username` is prefix + the username claim, when that claim is a non-empty JSON string, and not when:

- the claim is `email` and the email is not verified: `email_verified` must be JSON `true` (a string `"true"` is not). When it is absent the API server accepts the email (k8s.io/apiserver `oidc.go`: "if the email_verified claim is present … it must be true"), the gateway does not unless `--oidc-emails-verified` (the mismatch can only refuse a Person, never name one the API server would not);
- the result starts with `system:` (never derived, so it matches no stamp).

`Email` is the `email` claim unchanged, `EmailVerified` the same rule as above; on a provider without `email_verified` and without `--oidc-emails-verified`, `emails:` entries match nobody. The decision event records the derived username (`caller.username`).

### Browser login

A request with no credential that is a browser navigation (`GET` or `HEAD` with `Accept` containing `text/html`) is answered with a login instead of `401`. Every step is answered by the gateway itself, before anything about a target is looked up, so it reveals nothing about Sandboxes:

| # | Request | Gateway answers |
|---|---|---|
| 1 | `GET https://<host><path>`, no credential | `302` to the issuer's `authorization_endpoint` (`response_type=code`, `client_id`, `redirect_uri=https://<login-host>/callback`, `scope`, `state`, `nonce`, `code_challenge` and `code_challenge_method=S256`), `Set-Cookie: __Host-boxe-login=<b>` (10 minutes), `boxe-deny-reason: login_required`. `state` is sealed for the login host and holds the hostname, the return path, the nonce, the PKCE verifier, the hash of `b` and an expiry (10 minutes) |
| 2 | The issuer redirects to `https://<login-host>/callback?code&state` | State opens and is fresh; the code is exchanged at the token endpoint with the verifier and the client's secret; the ID token verifies (signature, `iss`, `exp`, `nbf`, `aud` the client ID) and its `nonce` equals the state's. `302` to `https://<host>/.boxe/oidc/session?ticket=<t>`, the ticket sealed for `<host>` only, valid 60 s, holding the session |
| 3 | `GET https://<host>/.boxe/oidc/session?ticket` with `__Host-boxe-login` | The ticket opens for this hostname, is fresh, and the login cookie's hash matches (login CSRF: only the browser that started the login finishes it). `302` to the return path, `Set-Cookie: __Host-boxe-session=<sealed>; Path=/; Max-Age=<ttl>; Secure; HttpOnly; SameSite=Lax`. The login cookie is left to lapse: every answer sets at most one cookie, because Envoy keeps only the last `Set-Cookie` of an `ext_proc` immediate response |

Any failure at 2 or 3 is `401 login_failed`; other paths on the login host are `404 host_unknown`. The path `/.boxe/oidc/session` is the gateway's on every ingress hostname and never reaches a Guest.

**One cookie per hostname.** Cookies carry no `Domain` attribute, and the `__Host-` prefix makes the browser refuse one that does, so a cookie is sent only to the exact hostname that set it (`x.direct.<ns>.<domain>` is under `<ns>.<domain>`, so a `Domain` cookie would leak between them). The sealed value is bound to its hostname, so a cookie copied to another hostname, another Sandbox's or another port of the same Sandbox, is `401 session_invalid`. A session past its lifetime is `401 session_expired`. A browser navigation with an invalid or expired cookie gets the login again; its landing replaces the cookie. More than one `__Host-boxe-session` is `session_invalid`.

### Bearer tokens

With no other credential, `Authorization: Bearer <jwt>` from the issuer: signature, `iss`, `exp`, `nbf`, and `aud` containing one of `--oidc-audiences`. Wrong audience `person_token_wrong_audience`, expired `person_token_expired`, anything else (and two `Authorization` headers) `person_token_invalid`; all `401` with `WWW-Authenticate: Bearer realm="boxe"`. Any other scheme (`Basic`) is not the gateway's: the request is unauthenticated.

### A Person's credential never reaches the Guest

The bearer token a Person authenticated with is removed (it could be replayed against another Sandbox, or the API server). The `__Host-boxe-session` and `__Host-boxe-login` cookies are removed from `Cookie` for every Caller, the rest of the header is re-joined in order (`; `), and `Cookie` is removed when nothing is left; a request carrying neither has its `Cookie` untouched.

## What the gateway checks, on every request

In this order; the first failure decides and nothing after it runs. Every refusal is answered by the gateway itself: **no node is contacted**.

| # | Check | Refusal (the Caller sees) |
|---|---|---|
| 1 | A method other than `CONNECT`, exactly one `:authority` | `400`, `request_malformed` |
| 2 | `:authority`'s host equals the SNI | `421`, `host_sni_mismatch` |
| 3 | The Caller, above (People: the login steps answer here). Before anything about the target is looked up, so an unauthenticated Caller learns nothing about which Sandboxes or ports exist | `401` (`caller_unauthenticated`, `caller_ambiguous`, `certificate_invalid`, `token_invalid`, `token_expired`, `token_wrong_audience`, `session_invalid`, `session_expired`, `person_token_invalid`, `person_token_expired`, `person_token_wrong_audience`, `login_failed`), `302` (`login_required`), `503` (`token_keys_unavailable`, `oidc_unavailable`), `403` (`caller_sandbox_*`) |
| 4 | The hostname parses. By its syntax and the configured domain alone (`ingress.ParseHost`, a pure function): no cache is read | `404`, `host_unknown` |
| 5 | The Pod, Sandbox and Node caches are synced and their watches not failing | `503`, `identity_state_unknown` |
| 6 | The IngressPolicy cache is synced and its watch not failing. Before the target is looked up, so a `503` never depends on whether the target exists. A cache that can be read but is not trusted under the CRD skew guard (below) passes here and is refused at step 8 | `503`, `policy_unknown` |
| 7 | The hostname resolves to one live pod whose binding is `Claimed` (claimed form) or `Direct` (direct form) with that identity name. Unclaimed and Ambiguous targets are refused here, before any policy is read | `403`, `not_allowed` (event: `sandbox_not_found`, `sandbox_not_claimed`, `binding_ambiguous`, `pod_not_active`) |
| 8 | The IngressPolicy cache is trusted (the CRD skew guard, below), and `ingresspolicy.Decide` allows the Caller on the port, with the target's selection labels and creator stamp | `403`, `not_allowed` (event: `ingress_policy_untrusted`; `no_ingress_policy`, `caller_not_allowed`, `ingress_policy_invalid`) |
| 9 | The port is a TCP `containerPort` of the target pod's containers (`sandboxport.Exposes`, the function `boxe-node` uses). After the decision, so it tells nothing to a Caller the rules do not admit; a port a rule names but the pod does not declare is refused. For a boxe Sandbox the declared ports are exactly its own `spec.ports`; a `SandboxClass` has none | `403`, `port_not_exposed` |
| 10 | The pod's node has an IPv4 `InternalIP` | `503`, `sandbox_unreachable` |

**One answer before admission.** For a well-formed hostname and an authenticated Caller, every refusal at steps 7 and 8 is the same response, byte for byte apart from `x-request-id`: `403`, `boxe-deny-reason: not_allowed`, body `not_allowed` and a newline. Whether the Sandbox exists, has an identity, or has a policy, and whether that policy is invalid or simply does not admit the Caller, cannot be told apart on the wire. The decision event, the log line and the metrics keep the precise reason. Each of these paths reads only the in-memory caches (none does I/O another does not), and none is delayed artificially. Only a Caller admitted on the port (step 8 passed) learns `port_not_exposed` or `sandbox_unreachable`. One exception: a Person whose derived username equals the resolved target's creator stamp gets the precise reason (`no_ingress_policy`, `caller_not_allowed`, `ingress_policy_invalid`, `ingress_policy_untrusted`) in `boxe-deny-reason` and the body, so a creator can see why their own Sandbox refuses them; refusals before a target resolved (`sandbox_not_found` and the other step-7 reasons) stay `not_allowed` for everyone. The Caller who sees it already knows the Sandbox exists: they created it.

**The CRD skew guard.** An API server whose IngressPolicy CRD is older than this build, or stripped of a field, prunes that field from every IngressPolicy it serves; with `sandboxSelector.matchLabels` or `matchExpressions` pruned a policy selects every Sandbox of its namespace, and with a `from[].sandboxes` selector's pruned it admits every calling Sandbox there. The gateway therefore reads IngressPolicies exactly as `boxe-egress` reads EgressPolicies (one implementation, `internal/policyschema.Watch`):

- It watches the one CRD `ingresspolicies.boxe.samueltorres.github.io` by name (RBAC `get`, `list`, `watch` with that `resourceName`), and opens a new IngressPolicy watch on every change of the CRD's generation: a watch opened under one schema keeps delivering objects decoded under it.
- Every IngressPolicy LIST is one unpaged request (no `limit`, no `continue`, never a streamed WatchList) and is trusted only if it holds the IngressPolicy schema sentinel `boxe-system/boxe-schema-sentinel` (`deploy/charts/boxe/templates/ingress-schema-sentinel.yaml`) with every field this build knows intact. A refused LIST puts nothing in the cache; the reflector lists again with its backoff.
- The sentinel in the cache must stay intact: deleted, or delivered pruned by a watch event, the cache is untrusted until it is intact again.
- The sentinel is never a policy, whatever it selects. A policy holding a field this build does not know (a newer CRD) is refused: it admits nobody and its namespace's refusals are `ingress_policy_invalid`.

While the cache is untrusted, every request whose target resolves is refused at step 8 with `ingress_policy_untrusted` in the event and the one answer before admission on the wire (`403 not_allowed`), and `/readyz` fails (as `boxe-egress`'s does under its guard), so the replica leaves the Service. Right after a CRD change, until the new watch's first LIST is in, the cache is not synced: `503 policy_unknown` at step 6. There is no schema-revision annotation on the IngressPolicy CRD: the sentinel checks every IngressPolicy field. A deleted sentinel refuses all ingress install-wide until it is re-applied.

Then the request is forwarded: one HTTP/2 CONNECT to `boxe-node:9444` on that node ([ingress delivery](ingress-delivery.md)), carrying this one request as HTTP/1.1 to the Guest's port. If the node refuses the CONNECT or cannot be reached, the Caller gets `502`, `delivery_failed` (the node's own decision event says why; the gateway does not retry).

Refusals carry `boxe-deny-reason: <reason>` and a body of the reason and a newline, where the reason is the wire reason of the table above (`not_allowed` for steps 7 and 8; the event's reason otherwise). Every response, refusals included, carries `x-request-id`: the gateway's request ID, also in the decision event. If the `ext_proc` is unreachable Envoy answers `503` (`extproc_unavailable` in its own event).

## What the Guest receives

- The request, as HTTP/1.1, from the node's address (the TCP peer is never the Caller).
- **`boxe-caller`**, exactly once, set by the gateway: an [RFC 8941](https://www.rfc-editor.org/rfc/rfc8941) dictionary naming the verified Caller.

  | Caller | Value |
  |---|---|
  | Service | `kind=service, spiffe-id="spiffe://boxe.local/ns/ci/sa/runner"` |
  | Sandbox | `kind=sandbox, spiffe-id="spiffe://boxe.local/ns/research/sandbox/alice-1", sandbox-uid="7307c1a2-..."` |
  | Person | `kind=person, issuer="https://idp.example.com", subject="alice-id", username="oidc:alice@example.com", email="alice@example.com", email-verified=?1, groups=("team-a" "research")` |

  For a Person, `username` is present only when derived, `email` and `email-verified` only with an email; a value an sf-string cannot carry (outside 0x20–0x7E) leaves its member (or its group) out, and a Person whose `iss` or `sub` cannot be carried is refused. Members may be added; a Guest must ignore members it does not know.
- **Removed before forwarding** (case-insensitive): every header whose name starts with `boxe-` or `x-boxe-` (so every `boxe-` header the Guest sees is the gateway's, and a Sandbox Token never reaches a Guest, where it could be replayed), `x-auth-request-*`, `x-remote-*`, `x-ssl-client-*`, `x-forwarded-client-*`, and `x-forwarded-client-cert`, `x-forwarded-user`, `x-forwarded-email`, `x-forwarded-groups`, `x-forwarded-preferred-username`, `x-forwarded-access-token`, `x-client-cert`, `x-client-verify`, `x-spiffe-id`, `x-user`, `x-email`, `x-userinfo`, `remote-user`, `x-authenticated-user`, `x-authenticated-userid`, `x-jwt-payload`, `x-jwt-claims`, the `x-amzn-oidc-*` and `x-goog-authenticated-user-*` pair, and `x-ms-client-principal*` (`ingress.Stripped`). The Caller's `x-request-id` is replaced by the gateway's; `x-forwarded-for` is the address the gateway saw (Envoy `use_remote_address`).
- Everything else, `Authorization` and `Cookie` included, passes unchanged: it belongs to the Caller's protocol with the Guest's application, except a Person's own credential ([above](#a-persons-credential-never-reaches-the-guest)).

A Guest that makes its own decisions trusts `boxe-caller` only, and only because nothing else can reach its port.

## Timeouts

| Item | Value |
|---|---|
| Stream idle timeout (Caller side, HCM) | 3600 s. The one idle limit on a delivered stream, together with the delivery leg's `tcp_proxy` `idle_timeout`, also 3600 s; `boxe-node` has none. Per install: change both together in `deploy/charts/boxe/envoy/boxe-ingress/envoy.yaml` |
| Route timeout | None (`0s`): a response may stream for as long as it is not idle |
| Request headers | 10 s |
| Idle Caller connection | Closed after 300 s with no request |
| `ext_proc` | 2 s per message; past it, `503` |

## Decision events and metrics

One [decision event](decision-event.md) per request decided, stage `ingress`, component `ingress-gateway`, written by `boxe-ingress-extproc` on stdout. A refusal's event is written when it is decided. An allow's event is written when the delivery leg's CONNECT is answered, so that it carries the node's `delivery_id`: one forwarded request is one `ingress` event and one `delivery` event, joined on it.

`boxe-ingress-extproc` serves `:9091/metrics`: `boxe_decisions_total{component="ingress-gateway"}` (`reason="ingress_policy_untrusted"` counts the requests the CRD skew guard refused) and the event counters, `boxe_ingress_token_keys` (issuer keys loaded), `boxe_ingress_token_key_fetch_errors_total`, `boxe_ingress_delivery_records_total{result}` and `boxe_ingress_delivery_log_lag_bytes`. Envoy's stats are on `:15021/stats/prometheus`.

## Known limitations

- HTTP/1.1 to the Guest only (Guests serving h2c are not supported); WebSocket upgrades only over HTTP/1.1 (no RFC 8441 extended CONNECT).
- The new-hostname limit is per Egress Gateway replica: a Guest whose tunnels land on several replicas gets each replica's budget.
- One CONNECT per forwarded request: a Caller's keep-alive connection is not mirrored to the Guest.
- The serving-certificate minter certifies any syntactically valid hostname under the domain, within the minting limits above; during a sustained flood of new names, a hostname a replica has not yet certified can be refused until the flood stops (the limits are existence-blind).
- Nothing listening yet on a declared port is `502 delivery_failed` for every Caller, like any other delivery refusal.
- **Same-site requests between Sandboxes.** Every ingress hostname is one site (`<ingress-domain>` is not a public suffix), so `SameSite=Lax` does not stop a page served by Sandbox A from making a browser send B's session cookie on a same-site subresource request to B (CSRF against B's application; reading the answer still needs B's CORS consent). Host-only cookies keep A's pages from reading B's cookie.
- People's groups and username are read at login: a session is as stale as its age (at most `--session-ttl`, 30 minutes by default).
- The test cluster's issuer (`hack/oidc-up.sh`, `internal/personauth/oidctest`) logs a browser in by `login_hint` with no password; it is for tests only.
