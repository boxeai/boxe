---
title: CI
weight: 5
description: What GitHub Actions runs on a pull request, on main, every night and for a release, and how to run the same checks locally.
---

# CI

## What runs when

| Workflow | Pull request | Push to `main` | Nightly | Release tag | On demand |
|---|---|---|---|---|---|
| [`ci`](../../.github/workflows/ci.yaml): lint, generated-code check, vulnerability scan, unit, chart and envtest suites, example policies, the release build without its push, workflow audit | yes | yes, plus 20 s of every fuzz target | | yes, the same as `main`; nothing is published unless it passes | |
| [`fuzz`](../../.github/workflows/fuzz.yaml): Go fuzzing with a saved corpus | the targets the change can affect, 3 min each | | every target, 10 min each | | every target, for the time you give |
| [`release`](../../.github/workflows/release.yaml) | | | | yes | |
| [`e2e`](../../.github/workflows/e2e.yaml): the e2e suites on kind with Kata, on `linux/amd64` | the smoke suites, when the workflow, `hack/env.sh`, `deploy/kind/` or `deploy/kata/` change | | the smoke suites, production timings; on Sundays every suite instead | | the smoke suites, every suite, or a `-run` pattern |
| [`e2e-cilium`](../../.github/workflows/e2e-cilium.yaml): kind with Cilium as the CNI (legacy host routing, per-endpoint routes) and Kata, boxe installed with `node.cilium: legacyHostRouting`: `internal/enforce`'s kernel tests on the runner, the node and confinement suites, and a record of each sandbox node's TCX chains, quarantine marks and taints (`hack/cilium-inspect.sh`) | when the workflow changes | | | | the suites you give |
| [`fresh-cluster`](../../.github/workflows/fresh-cluster.yaml): the install guide and the quickstart, as written, on kind clusters built from nothing | | | | | yes, a release you give or the latest |
| [`site`](../../.github/workflows/site.yaml): the website | built, when the site or the docs change | built and published to GitHub Pages | | | yes |

The gate on the local kind cluster ([the gate](README.md#the-gate)) stays the verdict before a merge, on arm64. The `e2e` workflow is the amd64 run.

## The `e2e` workflow

The runner is a GitHub-hosted `ubuntu-latest` (4 CPUs, 16 GiB, `/dev/kvm`). The workflow sets it up as `hack/lima-up.sh` sets up a VM: `/dev/kvm` opened to the kind nodes, 2 MB huge pages for the Kata guests, kind's inotify limits. It then runs the cluster scripts `make cluster-up` runs after the VM, with `BOXE_DOCKER=host` ([one VM per session](README.md)), and `hack/oidc-up.sh` for `TestPeople`. Last, `make gate-full GATE_TIMING=production`, two suites at a time, with `GATE_RUN` set to the smoke suites of `test/e2e/select.conf`, to the pattern given, or empty for every suite. kind (`sigs.k8s.io/kind`) and kubectl are pinned in the workflow.

| Run | When | Takes |
|---|---|---|
| The smoke suites | every night but Sunday, on pull requests that change the runner setup, on demand (`gh workflow run e2e.yaml -f suites=smoke`) | about 10 minutes, cluster included |
| Every suite | Sundays, on demand (`gh workflow run e2e.yaml -f suites=full`) | about 90 minutes: 5 to set up the runner and the cluster, 85 to build, deploy and test; the job's limit is 3 hours |

Every suite runs weekly rather than nightly: it holds a runner for an hour and a half, and the nightly smoke run already shows that `main` installs and passes from nothing. Run it on demand before a release, beside the local `make gate-full`, and on a branch that changes what only amd64 can show. `-f run=<regexp>` runs that pattern instead of the suites chosen.

**The Kata pool.** The suites are sized for the test VM's 10 GiB pool of huge pages: `TestIngressGateway`'s Guests and warm pools alone hold more than 9 GiB at once, and a Guest that finds the pool empty fails to start (QEMU: `unable to map backing store for guest RAM: Cannot allocate memory`). The runner keeps 5 GiB of its memory for itself and gives the rest, 10 GiB, to the pool; the VM keeps 8 GiB, for use beside the cluster. With 5 GiB kept, the runner's available memory stays above about 2.9 GiB through every suite.

**A failed run** keeps the pods, events, boxe's logs and `kind export logs` as the `e2e-diagnostics` artifact for 7 days, with `hugepages.txt`: every 30 s, the pool's free and reserved huge pages (QEMU reserves a Guest's at start and takes them as the Guest touches them, so free less reserved is what a new Guest can get), the runner's available memory in MiB and the number of QEMU processes.

## The `fresh-cluster` workflow

It checks the user docs, not the code: that a reader who runs the commands of [the install guide](../install.md) and [the quickstart](../quickstart.md) in order gets what the docs say. [`hack/doc-run.py`](../../hack/doc-run.py) runs the shell blocks of one section of a doc as they stand, in one shell session across blocks (exported variables and the working directory carry over), and checks that the output holds every line of a `text` block that follows a shell block. A block with no such output must exit 0. So a command that is wrong, missing or out of order fails the run, at the doc's own section and block.

Two jobs, on the same runner setup as `e2e`:

- **install**: a kind cluster with nothing on it but what the guide's prerequisites table asks of the nodes (a control-plane node, which keeps its taint, a node for everything else, and a sandbox node, labelled and joining with both taints; no feature gates). The kind nodes get what Kata needs and a kind node lacks (`/dev/kvm` opened, D-Bus, a large `/dev/shm`). Then the guide: its prerequisites, the public roots from a checkout of the release, the install of the published chart (the latest release, or the one given), its verification and the outcomes it lists, and the quickstart from step 4 in that checkout.
- **quickstart**: both parts of the quickstart from this tree, with `BOXE_DOCKER=host` for the VM. Part 2 runs with a dummy model API key: the model API answers 401, and the decision event shows the key injected. The Guest shell of part 2's step 4 runs through `exec`.

Run it after changing either doc, and before a release: `gh workflow run fresh-cluster.yaml --ref <branch> [-f version=<version>]`. A step that departs from the docs says how in the workflow.

## The `ci` jobs

Each job is one or more `make` targets, so a failure reproduces locally with the same command.

| Job | Runs | Fails when |
|---|---|---|
| Lint | `make verify`, `make lint`, `make vulncheck`, and `go vet` in `hack/envoy-spike` (a module of its own) | generated code, the CRDs, the gRPC code or `go.mod` differ from what the generators and `go mod tidy` produce; `gofmt`, `go vet`, golangci-lint, shellcheck or `helm lint --strict` complain; govulncheck finds a known vulnerability on a path boxe calls |
| Test | `make test policy-test build` | a unit, chart, envtest or example-policy test fails, or a binary does not build |
| Workflow audit | `make lint-workflows` | actionlint, or zizmor's pedantic audit, finds a problem in `.github/` |
| Release build | `make release-dry-run VERSION=0.0.0-ci` | a component image or the Guest base image does not build for `linux/amd64` and `linux/arm64`, or the packaged chart fails the checks `hack/release.sh` makes before a push |
| Fuzz | `make fuzz FUZZTIME=20s` (not on pull requests) | a fuzz target crashes; the inputs are kept as the `fuzz-reproducers` artifact |

golangci-lint reads [`.golangci.yaml`](../../.golangci.yaml) and lints for `GOOS=linux`, where every component runs. It runs the default linters with golangci's standard exclusions for unchecked `Close` and print errors, and all staticcheck checks but two: error strings may start with a capitalised GLOSSARY term ("Sandbox team/a: ..."), and De Morgan rewrites are not suggested.

The linters and scanners run at pinned versions from the Makefile: golangci-lint is installed into `bin/tools/`, shellcheck, actionlint and zizmor run from pinned images in Docker, and govulncheck through `go run`. `go.mod`'s `toolchain` line pins the Go release CI and the release build use, so a Go security fix reaches CI through a commit.

## Workflow rules

zizmor (pedantic) and actionlint hold every workflow to these:

- Every workflow's token is read-only. Only the `release` job (`packages: write`, `id-token: write`) and the site's deploy job (`pages: write`, `id-token: write`) get more, and each extra permission carries a comment saying why.
- Every action is pinned by commit, with its version in a comment. Dependabot proposes updates.
- Checkouts keep no credentials (`persist-credentials: false`).
- Event data reaches a `run:` script through `env:`, never spliced into it.
- The release job restores no cache: what it publishes is built from nothing another workflow saved.

## Fuzzing

[`hack/fuzz.sh`](../../hack/fuzz.sh) finds every `func FuzzX(f *testing.F)` under `api/`, `cmd/` and `internal/` and runs it with `go test -fuzz`. `make fuzz` and both workflows use it, so a new target needs no registration.

- **Pull requests** fuzz only the targets the change can affect (`hack/fuzz.sh -changed <base>`): those whose package, or a package of this module it imports, has a changed file. A change to `go.mod`, `go.sum`, the script or the workflow affects every target, and a change to the chart's CRDs affects `internal/policy`, whose targets read the EgressPolicy CRD. Each runs for 3 minutes. A pull request that touches none runs none.
- **Nightly**, every target runs for 10 minutes, each in its own job.
- **The corpus persists.** Go keeps the inputs it finds interesting under `$GOCACHE/fuzz`. Each nightly job restores the newest saved copy for its target and saves the grown one under a new cache key; pull requests restore it and save nothing. GitHub evicts cache entries unused for a week, so the corpus lives as long as the nightly run does.
- **A crash fails the job.** `go test` minimises the input and writes it to the package's `testdata/fuzz/<Name>/`. The job summary shows it with the command that reproduces it, and the `fuzz-reproducer-<target>` artifact holds the file. Commit it with the fix: `go test` replays every file there.

An input that crashes `FuzzDecide` may be a request that gets past a policy, and a run's summary and artifacts are public. Fix it before discussing it in the open.

## Dependabot

[`.github/dependabot.yml`](../../.github/dependabot.yml) proposes weekly updates for Go modules, the workflows' actions, the base images of the component images and the Guest base image, and the npm packages of the site and the console. Each update waits 7 days after its release. Kubernetes and controller-runtime minor and major versions move together and are bumped by hand; Dependabot proposes their patch releases.

## Locally

```sh
make verify lint test policy-test build   # what the Lint and Test jobs run
make vulncheck
make lint-workflows                       # needs Docker
make release-dry-run VERSION=0.0.0-dev    # needs a buildx builder for both platforms
hack/fuzz.sh -changed origin/main         # the targets a pull request would fuzz
```

`make lint` needs Docker for shellcheck. `make verify` fails on any unstaged change under `api/`, `deploy/charts/boxe/` or in `go.mod` and `go.sum`, yours included: stage or commit your changes first.
