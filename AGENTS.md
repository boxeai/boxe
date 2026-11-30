# boxe

Design-stage repo. Read these before working:

- `GLOSSARY.md`: the project's vocabulary. Use these terms in code, docs and commit messages.
- `docs/architecture.md`: the source of truth for what boxe does and why.
- `docs/plan/README.md`: the work packages, their order and status. Start here to find what to build.
- `docs/adr/`: decisions that look odd without their reason.

## Rules

- **One work package per session.** Read its phase file, do that package, meet every line of its "Done when", update its status in `docs/plan/README.md`.
- **The architecture wins.** When implementation shows the design is wrong or unbuildable, stop, write what you found in `docs/findings/<package-id>.md`, and report it. Code follows the document; the document changes by decision, with the user.
- **Fail closed.** Any error, timeout or unknown state in an enforcement path denies.
- **Prove security claims from inside a Guest.** A confinement or credential property is done when an end-to-end test running in a Kata pod on kind shows it, including the negative case.
- **Real credentials stay out of the Guest and out of logs.** Log secret references, never values.

## Environment

- The test cluster is kind, named `boxe`, on the Lima VM `boxe`: `make cluster-up`, then `hack/kata-up.sh`. Set `DOCKER_HOST` with `eval "$(hack/env.sh)"` and always pass `--context kind-boxe` to kubectl.
- A second VM, `boxe2` (7 CPUs, 20 GiB), lets two gates run at once. `VM=<name>` picks the VM for `make` and every `hack/` script and e2e test (default `boxe`). Each VM has its own kind cluster named `boxe`, context `kind-boxe`. A VM other than `boxe` keeps its kubeconfig in `~/.kube/boxe-$VM.config`, which `eval "$(VM=boxe2 hack/env.sh)"` exports together with `VM`. Each VM has its own cluster lock (`hack/cluster-lock.sh path`): `/tmp/boxe-cluster.lock` for `boxe`, `/tmp/boxe-cluster-boxe2.lock` for `boxe2`. To run a gate on boxe2: `VM=boxe2 hack/cluster-lock.sh run <label> make gate VM=boxe2`. Bring boxe2 up with `make cluster-up VM=boxe2`.
- Images reach kind through each VM's own local registry (Q213), never `kind load`, which left an `import-…` reference per load on every node and filled the VM disk. `hack/registry-up.sh` (run by `hack/kind-up.sh`; idempotent) runs container `kind-registry` in the VM's Docker on the VM's 127.0.0.1:5001 and points every node's containerd at it. Build an image as `boxe/<name>:dev` in the VM's Docker, then `hack/image-push.sh boxe/<name>:dev` pushes it as `localhost:5001/boxe/<name>:dev`, the name manifests and tests use (`imagePullPolicy: IfNotPresent`), and re-pulls it on the nodes that already hold that tag. `make gate` garbage-collects the registry first (`make registry-gc`).
- Sandboxes use RuntimeClass `kata-qemu` locally (see `docs/findings/P0.2.md` for why), and must always set a memory limit.
- Docker Desktop hosts an unrelated kind cluster named `substrate`. Leave it and the default Docker context alone.
- Local images are arm64; release images are built for arm64 and amd64.

## Reference code on this machine

- `/Users/samuel/src/github.com/agent-substrate/substrate`: Apache-2.0. Source for forked pieces; keep licence headers and record each fork in `NOTICE`.
- `/Users/samuel/src/github.com/ate-tooling/ate-gress`: path matcher, policy engine and `ategressctl`. Changing that repo needs the user's go-ahead.
