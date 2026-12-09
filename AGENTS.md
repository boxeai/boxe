# boxe

Read before working:

- `GLOSSARY.md`: project vocabulary (use these terms in code, docs, and commits).
- `docs/dev/README.md`: repo layout, local kind/Kata environment, test layers, and gates.
- `docs/dev/architecture.md`: component architecture and invariants.
- `docs/dev/design-decisions.md`: lasting architectural choices and tradeoffs.
- `docs/dev/roadmap.md`: open work and open questions.

## Rules

- **Fail closed.** Any error, timeout, or unknown state in an enforcement path denies.
- **Prove security claims from inside a Guest.** Confinement and credential properties are done when an e2e test in a Kata pod on kind proves both positive and negative cases.
- **Real credentials stay out of the Guest and out of logs.** Log Credential URIs, never values.
- **The architecture wins.** When implementation shows the design is wrong or unbuildable, stop and report it to the user before working around it.
- **Examples are tested.** Every `EgressPolicy` and `IngressPolicy` under `examples/` has a `<name>.tests.yaml` beside it, and `make policy-test` must pass.
- **Keep docs current, short, and non-redundant.**
  - Update affected docs and `docs/dev/roadmap.md` in the same commit as code changes; describe current state only (no history, no package/decision IDs).
  - One source of truth per fact: code, `.proto` files, CRD schemas, and `--help` hold field/wire minutiae; docs explain concepts, guarantees, and usage concisely.
  - Keep prose scannable (short paragraphs/bullets, no walls of text) and avoid adding new doc files unless strictly necessary.
  - Only lasting architectural choices belong in `docs/dev/design-decisions.md`; tactical choices go in commit messages.

## Environment

See `docs/dev/README.md` for full setup. Guardrails to always follow:

- Use kind cluster `boxe` on Lima VM `boxe` (`make cluster-up`, `eval "$(hack/env.sh)"`, always pass `--context kind-boxe`). Leave Docker Desktop's default context and unrelated `substrate` cluster alone.
- Hold the VM cluster lock for deploys/gates (`hack/cluster-lock.sh run <label> make gate`). Never run heavy gates on `boxe` and `boxe2` concurrently. Run `make gate` before merge; `make gate-full GATE_TIMING=production` on request or before release.
- Push dev images through the VM's local registry with `hack/image-push.sh boxe/<name>:dev` (never `kind load`). Local images are arm64; releases build arm64 + amd64.
- Local Sandboxes use RuntimeClass `kata-qemu` and must set a memory limit.

## Reference code on this machine

- `/Users/samuel/src/github.com/agent-substrate/substrate` (Apache-2.0): source for forked pieces; keep licence headers and record each fork in `NOTICE`.
- `/Users/samuel/src/github.com/ate-tooling/ate-gress` (MIT): path matcher, policy engine, and `ategressctl`. Ask before modifying that repo.
