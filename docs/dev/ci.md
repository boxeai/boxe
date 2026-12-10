---
title: CI
weight: 5
description: GitHub Actions workflows, schedules, rules, and local commands.
---

# CI

## Workflows

| Workflow | Pull request | Push to `main` | Scheduled | Release tag | On demand |
|---|---|---|---|---|---|
| [`ci`](../../.github/workflows/ci.yaml) | Lint, Test, Workflow audit, Release build | Same + 20 s fuzz | | Same as `main` (gates release) | |
| [`fuzz`](../../.github/workflows/fuzz.yaml) | Affected targets (3 min each) | | Nightly: all targets (10 min each) | | All targets |
| [`e2e`](../../.github/workflows/e2e.yaml) | Smoke suites when runner/cluster config changes | | Nightly smoke; Sunday full (`linux/amd64`, production timings) | | Smoke, full, or `-f run=<regexp>` |
| [`fresh-cluster`](../../.github/workflows/fresh-cluster.yaml) | | | | | Runs `docs/install.md` & `docs/quickstart.md` via `hack/doc-run.py` |
| [`release`](../../.github/workflows/release.yaml) | | | | Multi-arch images, chart, `boxectl` binaries, cosign | |
| [`site`](../../.github/workflows/site.yaml) | Build check (on doc/site changes) | Build & deploy to Pages | | | Yes |

Local `arm64` confinement verification runs on [`boxe-fc-local`](README.md#single-node-local-mac--linux-boxe-fc-local-offline-capable) (`hack/fc-local/confinement-test.sh`) and multi-node checks run on [`boxe-fc-dev`](README.md#two-node-proxmox-cluster-boxe-fc-dev); `e2e` covers `linux/amd64` in CI.

## Key jobs and rules

- **`ci`:** `Lint` runs `make verify lint vulncheck` (golangci-lint for `GOOS=linux` via `.golangci.yaml`, shellcheck, `helm lint --strict`). `Test` runs `make test policy-test build`. `Workflow audit` runs `make lint-workflows` (`actionlint` + `zizmor` pedantic). `Release build` runs `make release-dry-run VERSION=0.0.0-ci`.
- **Workflow security rules:** Read-only `GITHUB_TOKEN` everywhere except `release` (`contents: write` for the GitHub release, `packages: write`, `id-token: write`) and `site` deploy (`pages: write`, `id-token: write`); all actions pinned by commit SHA; `persist-credentials: false`; event inputs passed via `env:`; no cache restored in `release`.
- **Fuzzing (`hack/fuzz.sh`):** Auto-discovers all `Fuzz*` targets. Nightly runs persist corpus in GitHub Actions cache; PR runs restore without saving. Treat any `FuzzDecide` crash as a potential policy bypass and fix before public discussion.
- **e2e runner:** Firecracker e2e suites run on `x86_64` Linux nodes with `/dev/kvm` and XFS `reflink=1` (two-node `boxe-fc-dev` cluster locally via `hack/fc-dev/`; GitHub-hosted `ubuntu-latest` for CI smoke/unit checks). Failed runs upload pod logs and events as `e2e-diagnostics` (7 days).
- **`fresh-cluster`:** Executes shell blocks in [install.md](../install.md) and [quickstart.md](../quickstart.md) with [`hack/doc-run.py`](../../hack/doc-run.py) and verifies expected output blocks. Run it on demand after editing either guide (`gh workflow run fresh-cluster.yaml --ref <branch>`).
- **Dependabot:** Weekly updates (7-day cooldown) for Go, GitHub Actions, Docker base images, and npm; Kubernetes/controller-runtime minor bumps are done manually.

## Run locally

```sh
make check                 # ci Lint + Test (needs Docker for shellcheck)
make vulncheck
make lint-workflows        # needs Docker
make release-dry-run VERSION=0.0.0-dev    # needs multi-arch buildx
hack/fuzz.sh -changed origin/main
```

Stage or commit changes under `api/`, `deploy/charts/boxe/`, or `go.mod` before running `make verify`.
