---
title: Developer guide
weight: 1
description: Repository layout, local kind/Kata environment, test layers, gates, and releases.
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

- **Fail closed.** Any error, timeout, or unknown state in an enforcement path denies.
- **Prove security claims from inside a Guest.** Confinement and credential properties are done when an e2e test in a Kata pod on kind proves both positive and negative cases.
- **Real credentials never enter the Guest or logs.** Log Credential URIs, never values.
- **The architecture wins.** If implementation shows the design is wrong or unbuildable, stop and discuss it with the user before working around it.
- **Keep docs lean and current.** Update affected docs in the same commit; one source of truth per fact (code, `.proto`, and CRD schemas hold wire/field details). Only lasting architectural choices go in [design-decisions.md](design-decisions.md).

## Repository layout

One Go module (`github.com/boxeai/boxe`). Everything is Go except Envoy and `web/console`.

```
api/v1alpha1/          CRDs: Sandbox, SandboxClass, SandboxPool, EgressPolicy, IngressPolicy
api/proto/             gRPC APIs (buf; generated code committed)
cmd/<binary>/          boxe-node, boxe-extproc, boxe-certminter, boxe-ingress-extproc,
                       boxe-identity, boxe-controller, boxe-podcert, boxe-ca,
                       boxe-credprovider-k8s, boxe-credprovider-aws, boxectl
internal/<package>/    Core packages; pure decision logic kept free of I/O
deploy/charts/boxe/    Helm chart (templates/, crds/, envoy/, tests/)
deploy/                kind/, kata/, agent-sandbox/, cert-manager/, monitoring/
hack/                  Cluster, registry, release, fuzz, and mutation scripts
test/e2e/              End-to-end suites in Kata pods on kind (build tag: e2e)
images/sandbox-base/   Guest base image
web/console/           React/Vite console UI (built output committed in internal/console/ui/dist)
site/, tools/          Hugo docs site and stub generator
docs/, examples/       User/dev docs and tested policy examples
```

Forked code keeps its licence header and is listed in [`NOTICE`](../../NOTICE).

## Local environment

boxe develops on kind inside a Lima VM (Kata requires `/dev/kvm`, which Docker Desktop lacks). On Apple Silicon, nested virtualisation is used.

```sh
make cluster-up              # Lima VM, kind + Cilium, Kata, agent-sandbox, cert-manager, audit log
eval "$(hack/env.sh)"        # sets DOCKER_HOST for the VM's Docker
make deploy                  # or `make gate`, which builds, pushes, deploys, and runs e2e
kubectl --context kind-boxe get nodes
```

Key environment facts:
- Always pass `--context kind-boxe` to `kubectl`.
- Leave Docker Desktop's default context and any unrelated `substrate` kind cluster alone.
- Local Sandboxes use RuntimeClass `kata-qemu` (arm64); every Sandbox must set a memory limit.
- On Linux with `/dev/kvm`, set `BOXE_DOCKER=host` to use the host Docker daemon instead of Lima (never on macOS).
- Nested Docker inside a Guest loop-mounts an ext4 image from `emptyDir` because overlayfs cannot sit on virtio-fs.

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
| `make build` | Build all `cmd/` binaries for `linux/$(ARCH)` into `bin/linux_$(ARCH)/`. |
| `make test` | `make render`, `make chart-test`, and `go test ./...` (unit, envtest, example policies). |
| `make render` | Render chart with `deploy/kind/boxe-values.yaml` into `bin/chart/boxe/templates/` (read by Go install-consistency tests). |
| `make chart-test` | Run `helm-unittest` suites in `deploy/charts/boxe/tests/`. |
| `make policy-test` | Run `boxectl test` and `boxectl lint --fail-on warning` on `examples/`. |
| `make lint` | `helm lint --strict`, `gofmt`, `go vet`, `golangci-lint` (`GOOS=linux`), `shellcheck`. |
| `make lint-workflows` | `actionlint` and `zizmor` audit of `.github/`. |
| `make verify` | Re-run `make generate proto` + `go mod tidy` and fail on drift. |
| `make vulncheck` | Run `govulncheck`. |
| `make generate` / `proto` | Regenerate deepcopy, CRDs, non-pruning markers, schema sentinels, and buf gRPC stubs. |
| `make console-ui` / `console-test` | Rebuild `web/console` into `internal/console/ui/dist` (hash checked by Go test) / run Vitest UI tests. |
| `make images` / `sandbox-base-image` | Build and push `:dev` images to `localhost:5001`. |
| `make deploy` | Apply CRDs, Helm upgrade release `boxe` (`GATE_TIMING=production` for prod timings), restart components. |
| `make e2e` / `gate` / `gate-full` | Run e2e suites (see [The gate](#the-gate)). |
| `make fuzz` | Run native Go fuzz targets (`FUZZTIME=60s`, `FUZZ=<pattern>`). |
| `make release` / `release-dry-run` | Multi-arch build/push for `VERSION=<semver>` (see [Releases](#releases)). |

## Testing and the gate

Test cheapest layers first: unit (`go test ./internal/...`) → chart (`make chart-test`) → install-vs-code & envtest (`make test`) → offline policy (`make policy-test`) → kernel nftables (`hack/nft-test.sh`) → threat mutations (`hack/threat-mutations.sh`) → fuzz (`make fuzz`) → e2e (`make e2e`).

### The gate

`make gate` is the pre-merge check; `make gate-full GATE_TIMING=production` is the full release check. Hold the cluster lock for both.

1. **Deploy (`make gate-deploy`):** GCs the VM registry, builds/pushes all images, cleans leftover `boxe-e2e-` namespaces, publishes public roots, Helm-upgrades `boxe` (replacing immutable `boxe-install` + restarting kubelets if settings changed), installs the e2e upstream CA, and restarts components.
2. **Suite selection (`hack/e2e-select.sh`):**
   - `make gate` runs the smoke suites plus suites mapped to changed paths in `test/e2e/select.conf` (every suite if a changed path is unmapped; nothing and no deploy if only docs changed). `GATE_RUN=<regexp>` overrides selection.
   - `make gate-full` runs every suite: **Disruptive** suites sequentially first, then **Isolated** suites in parallel (`E2E_PARALLEL=4`, bounded by the 10 GiB Kata huge-page pool in `test/e2e/parallel_test.go`).
3. **Timings:** Local kind uses shortened fail-closed timings (`deploy/kind/boxe-values.yaml`: 10 s stale-after, 30 s narrowing window) for fast iteration. `GATE_TIMING=production` applies production defaults (`deploy/kind/timing-production.yaml`: 30 s / 90 s).

Key e2e environment switches: `BOXE_E2E_KEEP=1` (keep namespaces), `BOXE_E2E_REBOOT=1` (node reboot test), `BOXE_E2E_ROTATION=1` (extra CA rotation), `BOXE_E2E_S2S_SSE_SECONDS=<n>`, `BOXE_TM_DISABLE=kata|token|nft` (red runs), `BOXE_E2E_KATA_POOL_MIB=<n>`. `TestPeople` needs `hack/oidc-up.sh` once per cluster; audit suites need `hack/audit-up.sh` (included in `make cluster-up`).

## Releases

Tagged `v<MAJOR.MINOR.PATCH[-PRERELEASE]>`. `hack/release.sh` builds `linux/amd64` and `linux/arm64` binaries and images (`Dockerfile.release`), verifies and packages the Helm chart, and pushes to `RELEASE_REGISTRY` (default `ghcr.io/<owner>/boxe`) with SLSA provenance, SBOMs, and `bin/release/<version>/digests.txt`.

To cut a release: run `make gate-full GATE_TIMING=production`, then push an annotated `v*` tag. `.github/workflows/release.yaml` re-runs CI checks, publishes images and chart via `hack/release.sh`, and keyless-signs every digest with `cosign`. First-time packages on GHCR must be switched to public in GitHub settings.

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
