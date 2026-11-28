# Phase 2: routes and static credentials

Outcome: rules match method and path, and header credentials are injected by the gateway from Secrets the Guest never sees.

Read architecture sections 5 and 6, and ate-gress's `docs/design.md` and `docs/threat-model.md`.

## P2.1 Importable matcher

ate-gress keeps its path matcher and policy engine under `internal/`. Needs the user's go-ahead before touching that repo.

Deliver: ate-gress's `pathmatch` (templates, canonical-path check, covers) and the reusable parts of its policy and `ctl` packages exported from ate-gress in a tagged release, or, if the user prefers, copied into boxe with attribution.

Done when boxe builds against the matcher, ate-gress's own tests still pass, and the choice (import or copy) is recorded in ADR 0004.

## P2.2 Routes in the policy

Deliver: `routes` (methods, paths, `caseInsensitive`) on `http` and `https` rules; `internal/policy` extended to decide a request.

Done when table tests cover:
- `routes` omitted allows any method and path; `paths` omitted allows any path; an empty `routes` list allows nothing.
- Path templates: literals, `*`, `**`, one trailing slash, per ate-gress's rules.
- Non-canonical paths (encoded `/`, `\`, `.`, `;`; dot segments; empty segments; non-ASCII) are denied on hosts with routes.
- Union of routes across rules and policies for the same host.
- The query string is ignored for matching.
- The gateway returns 403 with a reason header on a route denial.

## P2.3 Credential Provider contract and `k8s` provider

Deliver: `api/proto` `FetchCredential(reference, sandbox SPIFFE ID)`; `cmd/boxe-credprovider-k8s`. Substrate's `api/credprovider/v1` and `cmd/credential-provider/kubernetes-secrets` are the reference.

Done when:
- The provider accepts calls only from the Egress Gateway's identity.
- It returns a Secret key only when the Secret's namespace equals the namespace in the Sandbox's SPIFFE ID.
- Missing Secret, missing key, empty value and values with control characters each return a distinct error.
- A rotated Secret is served without restart.
- Its RBAC and a test show nothing else in the cluster needs Secret read access for this path.

## P2.4 Header replacement

Deliver: the `credential.header` effect (name, optional prefix, `secretRef`) in the API and the gateway.

Done when:
- A request that matched the rule and carries the header leaves the gateway with `prefix + secret`; the Guest's value is discarded.
- A request without the header gets no injection.
- A request to any other host, or to the same host through a Passthrough rule, never carries the secret.
- Two rules giving the same host different credentials reject both policies.
- Provider errors map to 403 (not found, not permitted) or 503 (unavailable, timeout) and the request is not forwarded.
- The secret value appears in no log, metric, event or error body.
- An `http` rule with a credential is accepted only with an explicit opt-in field, because it crosses cleartext.

## P2.5 Audit mode and rejected-policy status

Deliver: `enforcementMode: Audit`; `boxe-controller` writing an `Accepted` condition on each policy with the reason when rejected.

Done when:
- An Audit policy allows and emits a would-deny event; an Enforce policy on the same host takes precedence.
- A rejected policy allows nothing and keeps denying the hosts it names; the condition message says what is wrong.
- Metrics expose rejected-policy count and decisions by reason.

## P2.6 `boxectl`

Deliver: `boxectl test`, `explain` and `lint` over policy files, using `internal/policy` itself. ate-gress's `ategressctl` and its test-file format are the starting point.

Done when:
- `test` runs a file of allow, deny and audit expectations per Sandbox label set and exits non-zero on mismatch.
- `explain` prints the verdict, deciding rule and credential reference for one request.
- `lint` reports schema errors, conflicts, shadowed rules and credentials on cleartext rules.
- Every example policy in the repo has a test file that passes in CI.

## P2.G Gate

Done when `make e2e` additionally shows, from a Guest:
- A model API call succeeds with a placeholder key against a test upstream that requires the real one, and the allowed path works while another path on the same host is denied.
- A read-only rule on a test Git host allows clone and denies push.
- The real secret cannot be obtained from inside the Guest by any request the policy allows, including sending the placeholder to a different allowed host.
