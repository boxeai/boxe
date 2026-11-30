# Phase 7: console

Outcome: one local web UI (`boxectl console`, ADR 0007) to see and change everything boxe adds to a cluster, and to watch what each Sandbox is allowed and refused, so each phase can be checked on kind without a page of `kubectl`.

The design is the prototype published during design (Sandboxes at scale, Overview, Egress and Ingress Policy editors, Templates, Credentials, Test a request). The API between the page and `boxectl` is `docs/contracts/console-api.md`.

## P7.1 The console

Deliver:

- `boxectl console [--kubeconfig] [--context] [--address 127.0.0.1:0] [--no-browser]`, serving the embedded UI and the API in `docs/contracts/console-api.md`, on the user's own kubeconfig with no impersonation (the P5.5 rule).
- `internal/console`: informer caches (boxe Sandboxes, claims, agent-sandbox Sandboxes, pods, templates, warm pools, both policy kinds, Secret metadata only, the k8s Credential Provider's grant table, the install settings), the decision-event follower over `boxe-egress`, `boxe-ingress` and `boxe-node` logs, and the HTTP API.
- Exported entry points in `internal/sandboxcli` and `internal/ctl` so the console uses the same summary, create, delete, explain and lint code as the CLI, not a copy. Since P8.1 the console creates and deletes boxe Sandboxes, as `boxectl sandbox create` and `delete` do, and lists SandboxClaims written directly beside them.
- `web/console`: the React and TypeScript UI, built with Vite into `internal/console/ui/dist`; `make console-ui`.

Done when:

- Every view in the design works against kind: Overview, Sandboxes (search, status, template, creator and blocked filters, sorting, paging, bulk delete), a Sandbox (activity, can reach, settings), Templates (list, create, edit, delete with its warm pool), Egress Policies and Ingress Policies (list, create, edit, delete, Audit to Enforce), Credentials (the `boxe-secret://` URIs the policies name: Secrets by label and grant, the grant table, AWS role trust policies, other providers' URIs) and Test a request.
- An e2e test against kind, through the API only: creates a Sandbox from a template (a boxe Sandbox), sees it bound with its certificate issued, applies an EgressPolicy, makes one allowed and one refused request from inside the Guest and sees both decision events for that Sandbox on the console's event stream, explains the refused one with the same reason, edits the policy to allow it and sees the next request allowed, then deletes the Sandbox.
- The server refuses: a request with a foreign `Host` header, a request without the session cookie, a write without the custom header, and any address but loopback by default; each has a unit test.
- No handler reads a Secret's data, shown by a test with a fake client that fails on any Secret `get` or `list` that is not metadata-only.
- A user without a permission sees the action disabled with the reason, from a `SelfSubjectAccessReview`, tested with a fake client.
- `go build ./cmd/boxectl` works without Node, and a test fails when the source hash the build records in `internal/console/ui/dist` differs from a hash of `web/console`'s sources.

## P7.G Phase 7 gate

Done when the P7.1 e2e test passes in `make gate` and the user has walked through each view on kind.
