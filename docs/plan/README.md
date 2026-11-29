# Implementation plan

Work is cut into packages sized for one agent session each. A package has an ID, what it depends on, what it delivers, and a "Done when" list that is checkable and exhaustive. Phases run in order; each ends with a gate. Within a phase, packages whose dependencies are met can run in parallel.

Phase files hold the detail. Load only the phase you are working on.

| Phase | File | Outcome |
|---|---|---|
| 0 | [phase-0-prototypes.md](phase-0-prototypes.md) | The risky assumptions are proven or the design is revised |
| 1 | [phase-1-host-egress.md](phase-1-host-egress.md) | A Guest can reach only allowed hosts, through the gateway, under its own identity |
| 2 | [phase-2-routes-and-credentials.md](phase-2-routes-and-credentials.md) | Method and path rules; header credentials injected |
| 3 | [phase-3-aws.md](phase-3-aws.md) | SigV4 re-signing with per-Sandbox role credentials, against a simulator |
| 4 | [phase-4-ingress.md](phase-4-ingress.md) | Authenticated ingress and sandbox-to-sandbox calls |
| 5 | [phase-5-hardening.md](phase-5-hardening.md) | Every threat-model row has a test; failure modes verified |
| 6 | [phase-6-eks.md](phase-6-eks.md) | The same suite passes on EKS with real AWS |

## Status

Was blocked 2026-11-29, now cleared (see `docs/findings/overnight-incidents.md`): the Lima VM disk was full (96 of 96 GB), mostly about 640 stale `import-…` image references per kind node left by repeated `kind load`. `crictl rmi --prune` does not remove them; `ctr -n k8s.io images rm` does, and needs the user (the safety check blocks agents from it). Follow-up task: load images through a local registry (kind's documented pattern) so nothing accumulates in the nodes.

Last full `make gate` on main: 2026-11-29, commit 1be9aa0 (phases 1–2 so far, P3.1, P3.2, P4.1–P4.3), 15 e2e suites passed in 871 s.


Update this table when a package changes state: `todo`, `doing`, `done`, `blocked` (with a pointer to the finding).

| ID | Package | Depends on | Status |
|---|---|---|---|
| P0.1 | Local cluster | | done |
| P0.2 | Kata in kind, with Docker in the Guest | P0.1 | done |
| P0.3 | agent-sandbox object model | P0.2 | done |
| P0.4 | Node enforcement | P0.2 | done |
| P0.5 | PodCertificates on kind | P0.1 | done |
| P0.6 | Envoy tunnel, MITM and body-mode switch | P0.1 | done |
| P0.G | Phase 0 gate | P0.2–P0.6 | done |
| P1.1 | Repo scaffolding | P0.G | done |
| P1.2 | Contracts | P0.G | done |
| P1.3 | EgressPolicy API and host-level engine | P1.1, P1.2 | done |
| P1.4 | Component identity | P1.1 | done |
| P1.5 | Identity service: Sandbox Certificates | P1.2, P1.4 | done |
| P1.6 | Node agent: discovery and nftables | P1.1, P1.2 | done |
| P1.6b | Startup taint, listener-port input rule | P1.8 | done |
| P1.7 | Node agent: Tunnel | P1.5, P1.6 | done (against a test gateway; renewal unit-tested only) |
| P1.8 | Node agent: DNS relay | P1.3, P1.6 | done |
| P1.9 | Egress gateway | P1.3, P1.5 | done |
| P1.10 | Trust bundle and base image | P1.9 | done |
| P1.11 | Decision log and metrics | P1.9 | done |
| P1.G | Phase 1 gate: end-to-end suite (`make gate`, `docs/findings/P1.G.md`) | P1.7–P1.11 | passed 2026-11-29, awaiting the user's sign-off |
| P2.1 | Importable matcher | P1.G | done (started before P1.G, by decision; copied, see ADR 0004) |
| P2.2 | Routes in the policy | P2.1 | done; follow-ups D80 and D81 applied; D82 proposed, awaiting the user |
| P2.3 | Credential Provider contract and `k8s` provider | P1.G | done |
| P2.4 | Header replacement | P2.2, P2.3 | done (D50–D57 decided, applied) |
| P2.5 | Audit mode and rejected-policy status | P2.2 | done (D40–D45 decided) |
| P2.6 | `boxectl` | P2.2 | done (D46–D49 decided) |
| P2.G | Phase 2 gate | P2.4–P2.6 | todo |
| P3.1 | Sandbox Tokens and the issuer | P2.G | done (D28–D33 decided, follow-ups done) |
| P3.2 | SigV4 signer library | P2.G | done (D9 applied, D10 decided) |
| P3.3 | `aws` provider | P3.1 | done (D34–D38 decided; D36, D37 applied) |
| P3.4 | SigV4 effect in the gateway | P3.2, P3.3 | done (final cluster run pending: VM disk full; `docs/decisions/P3.4.md`) |
| P3.G | Phase 3 gate, against the simulator | P3.4 | todo |
| P4.1 | IngressPolicy API and engine | P3.G | done (D5–D8 decided) |
| P4.2 | Creator stamping | P3.G | done (D2–D4 decided; empty-pool claims are cold-created, `docs/findings/P4.2-followup.md`) |
| P4.3 | Node agent: ingress delivery | P3.G | done (D26–D27 decided; open-streams gauge follow-up) |
| P4.4 | Ingress gateway: Services and Sandboxes | P4.1, P4.3 | done (D39, D60–D67 decided; D60, D66 applied; D67 lands in P4.6) |
| P4.5 | Ingress gateway: People | P4.2, P4.4 | done (`docs/findings/P4.5.md`; open points: cross-Sandbox CSRF, session key rotation) |
| P4.6 | Sandbox Token effect; streaming and WebSockets | P4.4 | todo |
| P4.G | Phase 4 gate | P4.5, P4.6 | todo |
| P5.1 | Threat-model test matrix | P4.G | todo |
| P5.2 | Failure modes | P4.G | todo |
| P5.3 | Fuzzing | P4.G | todo |
| P5.4 | Install and user docs | P4.G | todo |
| P6.1 | EKS cluster and node groups | P5.1 | todo |
| P6.2 | Suite on EKS | P6.1 | todo |
| P6.3 | Real IRSA-style flow | P6.2 | todo |

## Layout the packages assume

One Go module, `github.com/samueltorres/boxe`.

```
api/v1alpha1/         CRD types
api/proto/            gRPC contracts between components
cmd/<binary>/         boxe-node, boxe-extproc, boxe-certminter, boxe-identity, boxe-controller,
                      boxe-podcert, boxe-credprovider-k8s, boxe-credprovider-aws, boxectl
internal/<package>/   one package per concern; pure decision code kept free of I/O
deploy/               manifests for the kind cluster and for release
hack/                 cluster and environment scripts
test/e2e/             tests that run workloads in Kata pods on kind
docs/contracts/       wire contracts between components
docs/findings/        what prototypes and blocked packages discovered
```
