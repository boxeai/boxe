---
status: accepted
---

# `boxectl console` is a local web UI on the user's own kubeconfig

boxe has grown enough objects that checking a phase by hand means many `kubectl` and `boxectl` calls: claims, Sandboxes, pods, both policy kinds and their conditions, templates and warm pools, labelled Secrets, and decision events spread over every `boxe-egress`, `boxe-ingress` and `boxe-node` pod. We want one place to see and change all of it, and to watch what a Sandbox is allowed and refused, while testing each phase on kind.

So `boxectl console` starts a web UI on `127.0.0.1`, served by the `boxectl` process, using the same kubeconfig and the same rules as `boxectl sandbox` (ADR 0005). It reads through informers held in the process, writes the same objects a person would write with `kubectl` or `boxectl` (the boxe `Sandbox` that `boxectl sandbox create` writes since P8.1, `EgressPolicy`, `IngressPolicy`, `SandboxTemplate`, `SandboxWarmPool`), and follows the decision-event logs of the boxe components (`docs/contracts/decision-event.md`). It decides nothing: explanations and lint use the gateway's own code (`internal/policy`, `internal/lint`, `internal/ctl`), and every enforcement point still enforces on its own. *Amended by P8.4 (D112–D123, [`docs/decisions/Q188-sandbox-api-ruling.md`](../decisions/Q188-sandbox-api-ruling.md)): the console no longer writes templates or warm pools. A read-only Sandbox Classes page lists the `SandboxClass`es the user may use, and New Sandbox writes a boxe Sandbox of a class, with image, env, resources and args inside its bounds. The template editor is gone ([`docs/contracts/console-api.md`](../contracts/console-api.md)).*

The frontend is a React and TypeScript app under `web/console`, built with Vite. Its built files are committed under `internal/console/ui/dist` and embedded with `go:embed`, so `go build` needs no Node toolchain; `make console-ui` rebuilds them, recording a hash of the sources, and a test fails when that hash no longer matches.

## Considered options

- **A Deployment in the cluster behind `boxe-ingress`, acting for each Person.** Shareable, but it is the boxe server ADR 0005 rejected: a new component that impersonates users and needs its own RBAC, session handling and threat model. It can come later on top of the same API code.
- **A terminal UI.** No browser needed, but the policy and template editors, the request feed and the explain trace are what we want to look at, and they fit a page better.
- **No build step (plain JavaScript modules).** Keeps the repo Go-only, but the UI has editors with live validation and a large list; the user chose React and Vite.

## Consequences

- No architecture change: the console is a client. Everything it can do, the user's kubeconfig can already do; RBAC decides, and the UI hides or disables what a `SelfSubjectAccessReview` says is refused.
- A local HTTP server holding the user's credentials is a target for other pages in the same browser. The server listens on loopback only, refuses any `Host` but its own address (DNS rebinding), requires a random per-run token (passed once in the launch URL, then held in an `HttpOnly`, `SameSite=Strict` cookie), requires a custom header on every write so a cross-site form cannot send one, and answers no CORS.
- Secret values are never read: Secrets are watched as metadata only (`PartialObjectMetadata`), and the console never asks for a Secret's data.
- Activity needs `get` on `pods/log` in `boxe-system`. Without it the console shows Sandboxes and policies and says activity is unavailable, rather than guessing.
- Search, filters and per-Sandbox counts come from the process's own caches, so the read-only index discussed in design is not needed while the console runs locally. Counts start when the console starts, from the last hour of logs it can read.
- `boxectl` gains a frontend toolchain for development only (`web/console`, Node and npm), not for building or releasing the binary.
