---
title: Developer guide
weight: 1
description: Repository layout, Firecracker dev cluster environment, test layers, gates, and releases.
---

# Developer guide

For people changing boxe. To use boxe, start at [the overview](../overview.md).

Read first:
- [`GLOSSARY.md`](../../GLOSSARY.md): project vocabulary.
- [Architecture](architecture.md): how boxe works inside.
- [Design decisions](design-decisions.md): lasting architectural choices and tradeoffs.
- [Roadmap](roadmap.md): open work and open questions.
- [CI](ci.md): GitHub Actions workflows and local equivalents.

## Working rules

Run `make check` for automated checks (tests, architecture/vocabulary/script guardrails, linters, and generated-file drift). Remaining rules:

- **Fail closed.** Any error, timeout, or unknown state in an enforcement path denies.
- **Prove security claims from inside a Guest.** Confinement and credential properties require positive and negative e2e tests in a Firecracker Guest on `boxe-fc-dev` (or CI).
- **Real credentials never enter the Guest or logs.** Log Credential URIs, never values.
- **The architecture wins.** Stop and discuss design flaws before working around them.
- **Keep docs lean and current.** Update affected docs and [roadmap.md](roadmap.md) in the same commit; one source of truth per fact, and only lasting architectural choices in [design-decisions.md](design-decisions.md).

## Repository layout

One Go module (`github.com/boxeai/boxe`). Everything is Go except Envoy.

```
api/v1alpha1/          CRDs: Sandbox, SandboxClass, SandboxSnapshot, EgressPolicy
api/proto/             gRPC APIs (buf; generated code committed)
cmd/boxe/              Single multi-command server binary (`anchor`, `ca-publish`,
                       `certminter`, `controller`, `credprovider-aws`,
                       `credprovider-k8s`, `extproc`, `forwarder`, `guest-agent`,
                       `guest-exec`, `identity`, `runner`, `version`)
cmd/boxectl/           Workstation and CI CLI binary
internal/<package>/    Core packages (`runner/`, `egress/`, `policy/`, `sandbox*`, ...);
                       pure decision logic kept free of I/O
deploy/charts/boxe/    Helm chart (templates/, crds/, envoy/, tests/)
deploy/                kind/, monitoring/
hack/                  Cluster (`fc-dev/`), registry, release, fuzz, and mutation scripts
test/e2e/              End-to-end suites in Firecracker Guests (build tag: e2e)
images/guest-base/     Firecracker Guest base rootfs and kernel build scripts
images/sandbox-base/   Default workload image
site/, tools/          Hugo docs site and stub generator
docs/, examples/       User/dev docs and tested policy examples
```

Forked code keeps its licence header and is listed in [`NOTICE`](../../NOTICE).

## Local Mac (`boxe-fc-local`) & two-node dev cluster (`boxe-fc-dev`)

### Single-node local Mac / Linux (`boxe-fc-local`, offline-capable)

On Apple Silicon macOS (or Linux with `/dev/kvm`), you can run a full local `arm64`/`amd64` Firecracker cluster inside a dedicated Lima VM (`boxe-fc-local`, `KUBECONFIG=~/.kube/boxe-fc-local.config`, `--context boxe-fc-local`) without any remote server:

```sh
make local-up       # Lima VM with /dev/kvm + XFS reflink=1 + kubeadm + Cilium + cert-manager + Firecracker
make local-deploy   # build & stage local-arch boxe image + Guest kernel/rootfs, deploy boxe chart
KUBECONFIG=~/.kube/boxe-fc-local.config kubectl --context boxe-fc-local get nodes
# Tear down later: make local-down
```

### Two-node Proxmox cluster (`boxe-fc-dev`)

Multi-node tests (such as cross-node `403 node_mismatch` impersonation) run on the two-node `kubeadm` cluster `boxe-fc-dev` (`boxe-fc-1` + `boxe-fc-2`, `KUBECONFIG=~/.kube/boxe-fc-dev.config`, `--context boxe-fc-dev`).

```sh
hack/fc-dev/proxmox-up.sh          # provision two x86_64 Proxmox VMs with KVM + XFS /var/lib/boxe
hack/fc-dev/cluster-up.sh          # kubeadm + Cilium + cert-manager + Firecracker/jailer
hack/fc-dev/stage-guest-artifacts.sh # build and stage Guest kernel + guest-base rootfs on nodes
hack/fc-dev/image-load.sh          # build and load boxe/boxe:dev onto both nodes
kubectl --context boxe-fc-dev get nodes
```

Key environment facts:
- Always pass `--context boxe-fc-dev` (with `KUBECONFIG=~/.kube/boxe-fc-dev.config`) to `kubectl`.
- Leave Docker Desktop's default context, local Lima `boxe`/`boxe2`, and unrelated clusters alone.
- Sandboxes run on `x86_64` sandbox nodes (`boxe.ai/sandbox-node=true`) with `/dev/kvm`, XFS `reflink=1`, and host cgroup v2 `MemoryMax` enforcement; every Sandbox must set a memory limit.
- Nested Docker and `kind` run natively inside the Guest's ext4 drives with overlayfs — no loop-mount workaround needed.

### Verification scripts on `boxe-fc-dev`

- `hack/fc-dev/slice2-gate1.sh`: proves two-node cross-node impersonation (`HTTP 403 node_mismatch`), same-node `200 OK`, positive/negative Guest egress, and zero Guest secrets.
- `hack/fc-dev/slice34-e2e.sh`: proves `SandboxSnapshot`, 3-way concurrent fork with distinct `boot_id`/`machine-id`/`urandom`, `ClassChanged` refusal, `spec.paused` pause/resume, and snapshot GC.

### Images and the local registry

Each VM runs `kind-registry` (`registry:3`) on `127.0.0.1:5001`, configured in every kind node's containerd (`/etc/containerd/certs.d/localhost:5001/hosts.toml`). Never use `kind load` (it leaks image refs and fills VM disk).

- Build locally as `boxe/<name>:dev`, then push via `hack/image-push.sh boxe/<name>:dev` (pushes as `localhost:5001/boxe/<name>:dev` and re-pulls on nodes holding the tag).
- `make registry-gc` prunes superseded `:dev` builds (hold the cluster lock while running).

### Multiple VMs and cluster locks

`VM=<name>` selects the Lima VM (default `boxe`; optional `boxe2`, each 6 CPUs / 18 GiB, kubeconfig `~/.kube/boxe-$VM.config`). Do not run heavy gates on both VMs concurrently (`boxe2` can crash under dual load; restart with `limactl stop -f boxe2; limactl start --tty=false boxe2`).

Always hold the VM's lock around deploys and e2e runs:

```sh
hack/cluster-lock.sh status
hack/cluster-lock.sh run my-change make gate
VM=boxe2 hack/cluster-lock.sh run my-change make gate VM=boxe2
```

Stop your own processes by PID, never with broad `pkill` patterns.

## Common make targets

| Target | Purpose |
|---|---|
| `make check` | Single local entry point: `test`, `policy-test`, `threat-mutations`, `build`, `lint`, `verify` (no cluster needed). |
| `make build` | Build all `cmd/` binaries for `linux/$(ARCH)` into `bin/linux_$(ARCH)/`. |
| `make test` | `make render`, `make chart-test`, and `go test ./...` (unit, envtest, example policies). |
| `make render` | Render chart with `deploy/kind/boxe-values.yaml` into `bin/chart/boxe/templates/` (read by Go install-consistency tests). |
| `make chart-test` | Run `helm-unittest` suites in `deploy/charts/boxe/tests/`. |
| `make policy-test` | Run `boxectl test` and `boxectl lint --fail-on warning` on `examples/`. |
| `make lint` | `helm lint --strict`, `gofmt`, `go vet`, `golangci-lint` (`GOOS=linux`), `shellcheck`. |
| `make lint-workflows` | `actionlint` and `zizmor` audit of `.github/`. |
| `make verify` | Re-run `make generate proto` + `go mod tidy` and fail on drift. |
| `make vulncheck` | Run `govulncheck`. |
| `make generate` / `proto` | Regenerate deepcopy, CRDs, non-pruning markers, and buf gRPC stubs. |
| `make images` / `sandbox-base-image` | Build and push `:dev` images (`boxe`, `sandbox-base`) to `localhost:5001`. |
| `make deploy` | Apply CRDs, Helm upgrade release `boxe` (`GATE_TIMING=production` for prod timings), restart components. |
| `make e2e` / `gate` / `gate-full` | Run e2e suites (see [The gate](#the-gate)). |
| `make fuzz` | Run native Go fuzz targets (`FUZZTIME=60s`, `FUZZ=<pattern>`). |
| `make release` / `release-dry-run` | Multi-arch build/push for `VERSION=<semver>` (see [Releases](#releases)). |

## Testing and the gate

Test cheapest layers first: unit (`go test ./internal/...`) → chart (`make chart-test`) → install-vs-code & envtest (`make test`) → offline policy (`make policy-test`) → threat mutations (`make threat-mutations`) → fuzz (`make fuzz`) → e2e (`make e2e`).

### The gate

`make gate` is the pre-merge check; `make gate-full GATE_TIMING=production` is the full release check. Hold the cluster lock for both.

1. **Deploy (`make gate-deploy`):** GCs the VM registry, builds/pushes all images, cleans leftover `boxe-e2e-` namespaces, publishes public roots, Helm-upgrades `boxe` (replacing `boxe-install` if its trust domain differs), installs the e2e upstream CA, and restarts components.
2. **Suite selection (`hack/e2e-select.sh`):**
   - `make gate` runs the smoke suites plus suites mapped to changed paths in `test/e2e/select.conf` (every suite if a changed path is unmapped; nothing and no deploy if only docs changed). `GATE_RUN=<regexp>` overrides selection.
   - `make gate-full` runs every suite: **Disruptive** suites sequentially first, then **Isolated** suites in parallel (`E2E_PARALLEL=4`).
3. **Timings:** Local kind uses shortened fail-closed timings (`deploy/kind/boxe-values.yaml`: 10 s stale-after) for fast iteration. `GATE_TIMING=production` applies production defaults (`deploy/kind/timing-production.yaml`: 30 s).

Key e2e environment switches: `BOXE_E2E_KEEP=1` (keep namespaces), `BOXE_E2E_REBOOT=1` (node reboot test), `BOXE_E2E_ROTATION=1` (extra CA rotation), `BOXE_TM_DISABLE=kata|token` (red runs), `BOXE_E2E_KATA_POOL_MIB=<n>`. Audit suites need `hack/audit-up.sh` (included in `make cluster-up`).

## Releases

Tagged `v<MAJOR.MINOR.PATCH[-PRERELEASE]>`. `hack/release.sh` builds `linux/amd64` and `linux/arm64` binaries and images (`Dockerfile.release`), verifies and packages the Helm chart, and pushes to `RELEASE_REGISTRY` (default `ghcr.io/<owner>/boxe`) with SLSA provenance, SBOMs, and `bin/release/<version>/digests.txt`. It also builds `boxectl` for Linux and macOS (`amd64`, `arm64`) into `bin/release/<version>/boxectl/` with a checksums file.

To cut a release: run `make gate-full GATE_TIMING=production`, then push an annotated `v*` tag. `.github/workflows/release.yaml` re-runs CI checks, publishes images and chart via `hack/release.sh`, keyless-signs every digest with `cosign`, and creates the GitHub release with the `boxectl` binaries, their checksums, and the checksums' `cosign` bundle. First-time packages on GHCR must be switched to public in GitHub settings.

## Docs and website

User docs live in `docs/`, dev docs in `docs/dev/`. Every site page starts with YAML front matter (`title`, `weight`, `description`) and `# <Title>`. [`tools/site-content`](../../tools/site-content/) generates Hugo stubs into `site/content/` (every Markdown file under `docs/` must match a `sources` entry or set `docsite: false`).

```sh
(cd site && npm ci)
hack/site.sh serve   # http://localhost:1313/boxe/
hack/site.sh build   # production build into site/public
```

## Reference repositories

- `/Users/samuel/src/github.com/agent-substrate/substrate` (Apache-2.0): source of forked CA, token/JWKS, and site tooling (record forks in [`NOTICE`](../../NOTICE)).
- `/Users/samuel/src/github.com/ate-tooling/ate-gress` (MIT): source of `internal/pathmatch`, route compilation, and offline test format (sync fixes manually; ask before modifying that repo).
