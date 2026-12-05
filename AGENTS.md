# boxe

Read these before working:

- `GLOSSARY.md`: the project's vocabulary. Use these terms in code, docs and commit messages.
- `docs/dev/README.md`: the developer guide (layout, environment, tests, gates).
- `docs/dev/architecture.md`: how boxe works inside. `docs/dev/contracts/` holds the wire formats between components.
- `docs/dev/design-decisions.md`: the choices that look odd without their reason.
- `docs/dev/roadmap.md`: the open work. Start here to find what to build.

## Rules

- **The docs describe the current state.** A change updates, in the same commit, every doc it affects: the user docs under `docs/`, the internals, the contracts and the examples. Docs carry no history and no decision or package IDs. The reason for a choice goes in the commit message, or in `design-decisions.md` when it shapes the design. When work finishes an item or opens a new one, update `docs/dev/roadmap.md`.
- **The architecture wins.** When implementation shows the design is wrong or can't be built, stop and report it to the user. Code follows the document; the document changes by decision, with the user.
- **Fail closed.** Any error, timeout or unknown state in an enforcement path denies.
- **Prove security claims from inside a Guest.** A confinement or credential property is done when an end-to-end test running in a Kata pod on kind shows it, including the negative case.
- **Real credentials stay out of the Guest and out of logs.** Log secret references, never values.
- **Examples are tested.** Every EgressPolicy and IngressPolicy under `examples/` has a `<name>.tests.yaml` beside it, and `make policy-test` must pass.

## Environment

- The test cluster is kind, named `boxe`, on the Lima VM `boxe`: `make cluster-up`, then `hack/kata-up.sh`. Set `DOCKER_HOST` with `eval "$(hack/env.sh)"` and always pass `--context kind-boxe` to kubectl.
- A second VM, `boxe2` (6 CPUs, 18 GiB, as `boxe`), gives each session its own cluster. Do not run heavy work on both VMs at once: `boxe2` has crashed (Lima: "The virtual machine is no longer live") every time two full gates ran together; restart it with `limactl stop -f boxe2; limactl start --tty=false boxe2`. Run gates on `boxe`, one at a time: `make gate` (the smoke suites plus those the change touches) before a merge, `make gate-full GATE_TIMING=production` (every suite) when the user asks for it and before a release. `VM=<name>` picks the VM for `make` and every `hack/` script and e2e test (default `boxe`). Each VM has its own kind cluster named `boxe`, context `kind-boxe`. A VM other than `boxe` keeps its kubeconfig in `~/.kube/boxe-$VM.config`, which `eval "$(VM=boxe2 hack/env.sh)"` exports together with `VM`. Each VM has its own cluster lock (`hack/cluster-lock.sh path`): `/tmp/boxe-cluster.lock` for `boxe`, `/tmp/boxe-cluster-boxe2.lock` for `boxe2`. To run a gate on boxe2: `VM=boxe2 hack/cluster-lock.sh run <label> make gate VM=boxe2`. Bring boxe2 up with `make cluster-up VM=boxe2`.
- Images reach kind through each VM's own local registry, never `kind load` (it left an `import-…` image reference per load on every node and filled the VM disk). `hack/registry-up.sh` (run by `hack/kind-up.sh`; idempotent) runs container `kind-registry` (registry:3) in the VM's Docker, published on the VM's 127.0.0.1:5001, and points every node's containerd at it. Build an image as `boxe/<name>:dev` in the VM's Docker, then `hack/image-push.sh boxe/<name>:dev` pushes it as `localhost:5001/boxe/<name>:dev`, the name manifests and tests use (`imagePullPolicy: IfNotPresent`), and re-pulls it on the nodes that already hold that tag. `make gate` garbage-collects the registry first (`make registry-gc`).
- Sandboxes use RuntimeClass `kata-qemu` locally, because kata-deploy ships Cloud Hypervisor for amd64 only. Every Sandbox must set a memory limit.
- Docker Desktop hosts an unrelated kind cluster named `substrate`. Leave it and the default Docker context alone.
- Local images are arm64; release images are built for arm64 and amd64.

## Reference code on this machine

- `/Users/samuel/src/github.com/agent-substrate/substrate`: Apache-2.0. Source for forked pieces; keep licence headers and record each fork in `NOTICE`.
- `/Users/samuel/src/github.com/ate-tooling/ate-gress`: path matcher, policy engine and `ategressctl`. Changing that repo needs the user's go-ahead.
