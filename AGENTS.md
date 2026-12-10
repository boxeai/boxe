# boxe

Read before working:

- `GLOSSARY.md`: project vocabulary (use these terms in code, docs, and commits).
- `docs/dev/README.md`: repo layout, local kind/Kata environment, test layers, and gates.
- `docs/dev/architecture.md`: component architecture and invariants.
- `docs/dev/design-decisions.md`: lasting architectural choices and tradeoffs.
- `docs/dev/roadmap.md`: open work and open questions.

## Verification

Run `make check` before finishing any change. It enforces unit/envtest/chart suites, `examples/` policy tests, threat-matrix mutations, `docs/` reference & site-content coverage, pure-package and `boxectl` dependency boundaries, `agent-sandbox` removal guard, strict `EgressPolicy` decoding, `NOTICE` sync, `GLOSSARY.md` vocabulary, script guardrails, `golangci-lint`, `shellcheck`, `helm lint`, and generated-file/`go.mod` drift (`make verify`).

## Rules (not auto-checked)

- **Fail closed.** Any error, timeout, or unknown state in an enforcement path denies.
- **Prove security claims from inside a Guest.** Confinement and credential properties are done when an e2e test in a Kata pod on kind proves both positive and negative cases.
- **Real credentials stay out of the Guest and out of logs.** Log Credential URIs, never values.
- **The architecture wins.** When implementation shows the design is wrong or unbuildable, stop and report it to the user before working around it.
- **Keep docs current.** Update affected docs and `docs/dev/roadmap.md` in the same commit as code changes (current state only; only lasting architectural choices in `docs/dev/design-decisions.md`).

## Environment

- Use kind cluster `boxe` on Lima VM `boxe` (`eval "$(hack/env.sh)"`, always pass `--context kind-boxe`). Leave Docker Desktop's default context and unrelated `substrate` cluster alone.
- Run cluster gates under the VM lock (`hack/cluster-lock.sh run <label> make gate`; enforced by `Makefile`). Never run heavy gates on `boxe` and `boxe2` concurrently. Run `make gate` before merge; `make gate-full GATE_TIMING=production` on request or before release.
- Local Sandboxes use RuntimeClass `kata-qemu` and must set a memory limit.

## Reference code

- `/Users/samuel/src/github.com/agent-substrate/substrate` (Apache-2.0): source for forked pieces (`NOTICE` sync is checked by `make check`).
- `/Users/samuel/src/github.com/ate-tooling/ate-gress` (MIT): upstream for path matcher, policy engine, and `boxectl`. Ask before modifying that repo.
