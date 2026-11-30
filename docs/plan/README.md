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
| 7 | [phase-7-console.md](phase-7-console.md) | One local web UI to see and change everything boxe adds, and watch each Sandbox's decisions (ADR 0007) |
| 8 | [phase-8-resource-api.md](phase-8-resource-api.md) | Platforms build on boxe's own CRDs, not agent-sandbox's (ADR 0008) |

## Status

Paused 2026-11-29 08:41 UTC at the user's request (Lima VM stopped). To resume: `make cluster-up` (restarts the VM and re-applies the node fixes), then `hack/oidc-up.sh` if TestPeople is to run. Work in flight, each on its own worktree and branch, unmerged:

- P2.G (phase 2 session): `make gate` passed at `7a57477` (main plus phase 2); merging to main.

Then: P3.G, P4.G, P5.1, P5.2, P5.4, and the local image registry task. Decisions taken overnight are in `docs/decisions/`; things for the user to review are in `docs/findings/overnight-incidents.md`.


Was blocked 2026-11-29, now cleared (see `docs/findings/overnight-incidents.md`): the Lima VM disk was full (96 of 96 GB), mostly about 640 stale `import-…` image references per kind node left by repeated `kind load`. `crictl rmi --prune` does not remove them; `ctr -n k8s.io images rm` does, and needs the user (the safety check blocks agents from it). Follow-up task: load images through a local registry (kind's documented pattern) so nothing accumulates in the nodes.

Last full `make gate` on main: 2026-11-30, eb611ba (P5.9, P5.11, P5.11b, P7.1 console, P8.1, P8.4 SandboxClass, per-VM clusters), on VM `boxe`: 37 suites passed, including TestSandboxClass, TestConsole, TestCredentialURIs and every new TestFailureModes case; the node-reboot case passed separately (`BOXE_E2E_REBOOT=1`, at dcd0994). The one failure is `TestFailureModes/D67-flood-at-the-ingress-listener`, a known flake (a real cold hostname occasionally wins the 1-per-second new-name token during the flood; it passes alone); whether to change that check is for the user (`docs/findings/P5.11.md`). 4056 s.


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
| P1.G | Phase 1 gate: end-to-end suite (`make gate`, `docs/findings/P1.G.md`) | P1.7–P1.11 | done (passed 2026-11-29; signed off by the user 2026-11-29) |
| P2.1 | Importable matcher | P1.G | done (started before P1.G, by decision; copied, see ADR 0004) |
| P2.2 | Routes in the policy | P2.1 | done; follow-ups D80 and D81 applied; D82 ruled (see `docs/decisions/D82-ruling.md`), not built, awaiting the user's review |
| P2.3 | Credential Provider contract and `k8s` provider | P1.G | done |
| P2.4 | Header replacement | P2.2, P2.3 | done (D50–D57 decided, applied) |
| P2.5 | Audit mode and rejected-policy status | P2.2 | done (D40–D45 decided) |
| P2.6 | `boxectl` | P2.2 | done (D46–D49 decided) |
| P2.G | Phase 2 gate | P2.4–P2.6 | done, `make gate` passed (24 suites, [findings](../findings/P2.G.md)); signed off by the user 2026-11-29. Open residual: D82, ruled; built in P5.12 |
| P3.1 | Sandbox Tokens and the issuer | P2.G | done (D28–D33 decided, follow-ups done) |
| P3.2 | SigV4 signer library | P2.G | done (D9 applied, D10 decided) |
| P3.3 | `aws` provider | P3.1 | done (D34–D38 decided; D36, D37 applied) |
| P3.4 | SigV4 effect in the gateway | P3.2, P3.3 | done (`docs/decisions/P3.4.md`; TestSigV4 passes in make gate) |
| P3.G | Phase 3 gate, against the simulator | P3.4 | passed 2026-11-29 (`make gate`, 27 suites, `docs/findings/P3.G.md`); phase 3 signed off by the user 2026-11-30 (Q210) |
| P4.1 | IngressPolicy API and engine | P3.G | done (D5–D8 decided) |
| P4.2 | Creator stamping | P3.G | done (D2–D4 decided; empty-pool claims are cold-created, `docs/findings/P4.2-followup.md`) |
| P4.3 | Node agent: ingress delivery | P3.G | done (D26–D27 decided; open-streams gauge follow-up) |
| P4.4 | Ingress gateway: Services and Sandboxes | P4.1, P4.3 | done (D39, D60–D67 decided; D60, D66 applied; D67 lands in P4.6) |
| P4.5 | Ingress gateway: People | P4.2, P4.4 | done (`docs/findings/P4.5.md`; open points: cross-Sandbox CSRF, session key rotation) |
| P4.6 | Sandbox Token effect; streaming and WebSockets | P4.4 | done (`docs/decisions/P4.6.md`, `docs/findings/P4.6.md`; TestSandboxToSandbox on kind, 630 s SSE) |
| P4.G | Phase 4 gate | P4.5, P4.6 | passed 2026-11-29 (`make gate`, 25 suites, `docs/findings/P4.G.md`); signed off by the user 2026-11-29 |
| P5.1 | Threat-model test matrix | P4.G | done (`docs/threat-matrix.md`, `docs/findings/P5.1.md`; 11 rows, each red-run once; AWS `sub` half of row 10 not red-run live) |
| P5.2 | Failure modes | P4.G | done except the node-reboot re-run (`docs/findings/P5.2.md`): every failure fails closed for new traffic with a measured recovery; two fail-open findings sent for rulings (held passthrough/WebSocket outliving its policy; boxe-node not noticing an unreachable API); after a node reboot the Guest had no egress for 5 min (fail closed, not recovered, undiagnosed: re-run with `BOXE_E2E_REBOOT=1` on a quiet cluster) |
| P5.3 | Fuzzing | P4.G | code done (`docs/findings/P5.3.md`; 25 targets, two fixes); the hour-per-target runs are deferred to the end of the project by the user: `make fuzz FUZZTIME=1h` |
| P5.4 | Install and user docs | P4.G | docs done (`docs/install.md`, `getting-started.md`, `policy-cookbook.md`, `operator-guide.md`); guide run as written on the existing kind cluster, not a fresh one: the fresh-cluster run is deferred to the end with the fuzz runs (it needs a second cluster or a rebuild) |
| P5.8 | Rotation and operability gaps from P5.4 | P5.4 | todo: overlapping rotation for the Sandbox CA, token issuer serving CA, component CA, egress MITM CA, ingress serving CA and people-session key (only Sandbox Token signing keys rotate today); ship alert rules (none ship); `boxectl test`/`lint` `--ingress-domain`; offline tests for IngressPolicy |
| P5.9 | Credential URIs and pluggable providers (ADR 0006, D90–D96) | P5.7 | done (`docs/decisions/P5.9.md`). Full gate at 38f9b9b: 33 suites passed; the one failure, `TestFailureModes/D67-flood-at-the-ingress-listener`, is a suspected timing flake outside P5.9, to be confirmed in the batch gate on main. |
| P5.10 | Sandbox pod admission policy | P5.1 | done (`docs/decisions/P5.10.md`, `docs/findings/P5.10.md`; TestSandboxPodAdmission on kind). Still open from P5.1: `boxe-node`'s nftables shape check compares rule counts, not rules; and a pod with a controller owner reference to a pod-less Sandbox could take its identity (P5.10 finding 3; suggested: only the agent-sandbox controller may create pods with Sandbox owners) |
| P5.11 | Fail-open fixes from P5.2 (D97, D98) | P5.2 | done (`docs/findings/P5.11.md`): the Tunnel resets a Sandbox's streams when its policy narrows (D97); boxe-node judges its API freshness from positive proof and fails DNS and delivery closed while stale (D98); both shown on kind in `TestFailureModes`. The node-reboot re-run found P5.2 finding 3's cause, boxe-node's single-file mount of the CRI socket going stale when containerd restarts, now fixed (mount `/run/containerd`). Open: the user's review of the readings in the findings; D67's cold-hostname check is flaky (not P5.11) ([rulings](../decisions/P5.2-fail-open.md)) |
| P5.12 | D82 non-pruning schema | P5.7, P5.9 | done ([D82](../decisions/D82-ruling.md#as-built-p512), approved by the user, Q211): EgressPolicy schema revision 7; both policy CRDs keep unknown fields under `spec`, both sentinels carry a canary at every preserved node, and `boxe-crd-revision` refuses an EgressPolicy CRD downgrade. Skew suites on VM `boxe` (TestRoutes, TestIngressCRDSkew, TestAudit) passed; full `make gate` at f6a8437: 37 suites passed, TestCredentials failed on its "old secretRef is refused" case, which D82 makes accepted; fixed and re-run alone, passed. Open points answered by the user: Q217 not needed while alpha; Q218 built in P5.13 |
| P5.13 | D82 follow-up: strict EgressPolicy decoding in boxe-node, the console and boxectl (Q218) | P5.12 | done on branch `p5.13-skew-followups`, not merged ([D82, as built](../decisions/D82-ruling.md#as-built-p513)): boxe-node, the console and boxectl decode EgressPolicies with the gateway's `policy.Decode`. On VM `boxe2` 2026-11-30: TestDNSRelay and TestFailureModes' policy cases passed, including the new `policy-selector-misspelled-with-open-connections` (held stream reset 1.5 s after the misspelling; the host answered NXDOMAIN 18/18 for the Sandbox the selector named and 20/20 once it named another). Q217 not built (not needed while alpha) |
| P5.5 | `boxectl sandbox` (ADR 0005) | P4.G | done (TestSandboxCLI on kind; the guide line moves to P5.4; decisions in code `DECISION(P5.5)`) |
| P5.6 | IngressPolicy status and published install settings | P5.5 | done (`docs/findings/P5.6.md`; TestIngressPolicyStatus on kind; decisions `DECISION(P5.6)`) |
| P5.7 | Ingress Gateway CRD skew guard | P5.6 | done (`docs/decisions/P5.7.md`; TestIngressCRDSkew on kind). The egress watch moved onto the shared `policyschema.Watch`: `TestRoutes/crd-skew` still to run live in the next full gate |
| P6.1 | EKS cluster and node groups | P5.1 | todo |
| P6.2 | Suite on EKS | P6.1 | todo |
| P6.3 | Real IRSA-style flow | P6.2 | todo |
| P7.1 | `boxectl console` (ADR 0007) | P5.5, P5.6, P8.1 | done (TestConsole passed on main dcd0994); P7.G walk-through of each view still to do (`docs/findings/P7.1.md`) |
| P7.G | Phase 7 gate | P7.1 | todo |
| P8.1 | The boxe `Sandbox` and its reconciler (ADR 0008, D100, D105, D106) | P5.5 | done (`docs/decisions/P8.1.md`, D107–D111; TestBoxeSandbox and TestSandboxCLI on kind, with the API server audit log from `hack/audit-up.sh`; full gate 2026-11-29: every suite passed except TestFailureModes, whose two failures are not P8.1's: the known P5.2 fail-open finding (held passthrough outlives its policy) and a timing flake in the D67 flood, which passed alone on rerun); merged with P5.9 on 2026-11-29 after unit tests, lint and policy tests only: the combined `make gate` was stopped before its e2e suites and must run next. P8.1's own gate passed every suite but TestFailureModes (P5.2's known passthrough finding, fixed by P5.11, and a D67 flood flake that passed alone) |
| P8.2 | Per-Sandbox selection label `boxe.dev/sandbox` (D102) | P5.10 | todo |
| P8.3 | `CredentialProvider` and `CredentialGrant` CRDs (D103, D104) | P5.9 | todo |
| P8.4 | `SandboxClass` and the typed boxe Sandbox (D112–D123) | P8.1 | done; the user answered its open points on 2026-11-30 (Q195–Q204, Q215, Q216, `docs/decisions/P8.4.md`): the class chooses its non-root UID and GID, and ports moved from the class to the Sandbox, both built on branch `p8.6-review-fixes`; TestSandboxClass, TestBoxeSandbox, TestSandboxCLI, TestIngressPolicyStatus and TestConsole pass on kind (boxe2). Gate on boxe2 2026-11-30: boxe2 died three times (Lima: "VM is no longer live") and was restarted; across the runs every suite passed except TestFailureModes' `policy-narrowed-window-through-a-stale-gateway` (P5.11's D97 timing case: the stale gateway reset the tunnel opened 8 s after the block), failing alike in two runs, in code P8.4 does not touch. Not merged |
| P8.5 | `SandboxPool` for warm starts (D121) | P8.4 | todo |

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
