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
- **Prove security claims from inside a Guest.** Confinement and credential properties are done when an e2e test in a Firecracker Guest on `boxe-fc-dev` (or CI) proves both positive and negative cases.
- **Real credentials stay out of the Guest and out of logs.** Log Credential URIs, never values.
- **The architecture wins.** When implementation shows the design is wrong or unbuildable, stop and report it to the user before working around it.
- **Keep docs current.** Update affected docs and `docs/dev/roadmap.md` in the same commit as code changes (current state only; only lasting architectural choices in `docs/dev/design-decisions.md`).

## Environment

- On `feat/firecracker-runner`, cluster gates target the two-node `kubeadm` cluster `boxe-fc-dev` on Proxmox VMs `boxe-fc-1`/`boxe-fc-2` (`KUBECONFIG=~/.kube/boxe-fc-dev.config`, `--context boxe-fc-dev`; provisioned via `hack/fc-dev/proxmox-up.sh` and `hack/fc-dev/cluster-up.sh`). Leave Docker Desktop's default context, local Lima `boxe`/`boxe2`, and unrelated clusters alone.
- Run `make gate` before merge; `make gate-full GATE_TIMING=production` on request or before release.
- Sandboxes run on `x86_64` sandbox nodes (`boxe.ai/sandbox-node=true`) with `/dev/kvm`, XFS `reflink=1`, and a memory limit enforced by host cgroup v2 (`MemoryMax`).

## Reference code

- `/Users/samuel/src/github.com/agent-substrate/substrate` (Apache-2.0): source for forked pieces (`NOTICE` sync is checked by `make check`).
- `/Users/samuel/src/github.com/ate-tooling/ate-gress` (MIT): upstream for path matcher, policy engine, and `boxectl`. Ask before modifying that repo.
