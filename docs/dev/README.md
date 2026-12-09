---
title: Developer guide
weight: 1
description: How the repository is laid out, how to run the local cluster and the tests, and the rules every change follows.
---

# Developer guide

This page is for people changing boxe. To use boxe, start at [the overview](../overview.md).

Read these first:

- [`GLOSSARY.md`](../../GLOSSARY.md): the project's vocabulary. Use its terms in code, docs and commit messages.
- [Architecture](architecture.md): how boxe works inside, and the rules each component keeps.
- [Design decisions](design-decisions.md): the choices that look odd without their reason.
- [Roadmap](roadmap.md): what is not built yet, and the open questions.
- [CI](ci.md): what GitHub Actions runs, and when.
- [Contracts](contracts/README.md): the wire formats between components, field by field.

## Working rules

- **Fail closed.** Any error, timeout or unknown state in an enforcement path denies. A cache that cannot be trusted, a provider that does not answer, a policy that cannot be decoded: each one denies.
- **Prove security claims from inside a Guest.** A confinement or credential property is done when an end-to-end test running in a Kata pod on kind shows it, including the negative case (the request that must be refused is refused).
- **Real credentials never enter the Guest or the logs.** Log secret references (credential URIs), never values. Examples and tests use Placeholders.
- **The architecture wins.** Code follows [the architecture](architecture.md). If you find mid-work that the design is wrong or cannot be built, stop and report it to the user with what you found. Do not work around it; the design changes by decision, with the user.
- **Docs change with the code.** A change updates every doc it affects (user guides, reference, architecture, contracts) in the same commit.
- **Reasons go in the commit message**, or, for a lasting choice, in [design-decisions.md](design-decisions.md). Docs describe the current state only.
- **Open work lives in [roadmap.md](roadmap.md)**, nowhere else. When you finish an item, remove it there.

## Repository layout

One Go module, `github.com/boxeai/boxe`. Everything is Go except Envoy and the console's web page.

```
api/v1alpha1/         CRD types: Sandbox, SandboxClass, EgressPolicy, IngressPolicy
api/proto/            gRPC contracts between components (buf; generated code committed)
cmd/<binary>/         boxe-node, boxe-extproc, boxe-certminter, boxe-ingress-extproc,
                      boxe-identity, boxe-controller, boxe-podcert, boxe-ca,
                      boxe-credprovider-k8s, boxe-credprovider-aws, boxectl
internal/<package>/   one package per concern; pure decision code kept free of I/O
deploy/charts/boxe/   the install, a Helm chart: settings, components, admission policies,
                      schema sentinels; the generated CRDs in crds/ (also embedded by
                      boxectl); the gateways' Envoy configuration in envoy/ (one
                      directory per gateway, one file per ConfigMap key); its
                      helm-unittest suites in tests/
deploy/kind/          the kind cluster config, the boxe chart's kind values, test OIDC provider,
                      audit policy
deploy/kata/          kata-deploy values
deploy/agent-sandbox/ the pinned agent-sandbox release
deploy/cert-manager/  the pinned cert-manager release
deploy/monitoring/    optional Prometheus alert rules, checked against the code
hack/                 cluster and environment scripts, code generators, fuzz and mutation runners
test/e2e/             end-to-end suites that run Guests in Kata pods on kind
images/sandbox-base/  the Guest base image
web/console/          the console's React app (built output committed in internal/console/ui/dist)
site/, tools/site-content/   the Hugo website
docs/                 user docs; docs/dev/ for developers
examples/             runnable examples, each EgressPolicy with its offline tests
```

Code copied from other projects keeps its licence header and is listed in [`NOTICE`](../../NOTICE).

## Local environment

boxe is developed on a kind cluster inside a Lima VM, because Kata needs `/dev/kvm` and Docker Desktop's VM has none. On Apple Silicon the VM runs with nested virtualisation.

### Bring up a cluster

```sh
make cluster-up              # Lima VM, kind cluster, Kata, agent-sandbox, cert-manager, API server audit log
eval "$(hack/env.sh)"        # DOCKER_HOST for the VM's Docker
make deploy                  # or `make gate`, which also builds and pushes the images
kubectl --context kind-boxe get nodes
```

`make cluster-up` runs `hack/lima-up.sh`, `hack/kind-up.sh`, `hack/kata-up.sh`, `hack/agent-sandbox-up.sh`, `hack/cert-manager-up.sh` and `hack/audit-up.sh`. `hack/helm-deploy.sh` (`make deploy`, `make gate`) runs `hack/cert-manager-up.sh` too, so an older cluster gets cert-manager on its next deploy. Each script is idempotent, so `make cluster-up` also restarts a stopped VM and re-applies the node fixes. `hack/kata-up.sh` can be run alone to reinstall Kata.

### Images and the local registry

Each VM runs its own image registry, and the kind nodes pull boxe's images from it. `hack/registry-up.sh` (run by `hack/kind-up.sh`, idempotent, safe on an existing cluster):

- runs container `kind-registry` (`registry:3`, pinned) in the VM's Docker, on the `kind` network, with its store in the Docker volume `kind-registry`, published on the VM's `127.0.0.1:5001` only;
- points each node's containerd at it: `/etc/containerd/certs.d/localhost:5001/hosts.toml` sends `localhost:5001` to `http://kind-registry:5000`. A cluster created from `deploy/kind/cluster.yaml` reads `certs.d` from the start; on an older node the script turns it on and restarts containerd, which leaves running containers alone;
- publishes ConfigMap `kube-public/local-registry-hosting`.

Images are built in the VM's Docker as `boxe/<name>:dev`. `hack/image-push.sh boxe/<name>:dev` pushes each as `localhost:5001/boxe/<name>:dev`, the name every manifest, example and e2e suite uses, and pulls it again on every node that already holds that tag, removing that node's previous build unless a container uses it. Pods use `imagePullPolicy: IfNotPresent`, so the next pod started on a node runs the new build; a node without the image pulls it when a pod first needs it. Nothing is copied into a node that does not run it, and nothing accumulates: `kind load`, which this replaces, left an `import-<date>` image reference per load on every node until the VM disk filled.

`make gate` first runs `make registry-gc` (`hack/registry-up.sh gc`), which deletes the superseded `:dev` builds from the registry, the nodes' superseded builds no container uses, and the VM Docker's dangling images; run it only while nothing pushes (hold the cluster lock). Only the kind test VMs use this registry: another cluster names its own registry in the chart's values ([install](../install.md#images-and-placement)).

Always pass `--context kind-boxe` to `kubectl`.

### Two VMs

There are two VMs, so that two gates can run at once:

| VM | Size | kubeconfig | Cluster lock |
|---|---|---|---|
| `boxe` (default) | 6 CPUs, 18 GiB | your default kubeconfig | `/tmp/boxe-cluster.lock` |
| `boxe2` | 6 CPUs, 18 GiB | `~/.kube/boxe-boxe2.config` | `/tmp/boxe-cluster-boxe2.lock` |

`VM=<name>` picks the VM for `make`, every `hack/` script and the e2e tests. Each VM has its own kind cluster named `boxe` with context `kind-boxe`. A VM other than `boxe` keeps its kubeconfig in `~/.kube/boxe-$VM.config`; `eval "$(VM=boxe2 hack/env.sh)"` exports it together with `VM`, so a shell set up for `boxe2` stays on `boxe2`.

On a Linux machine with `/dev/kvm`, `BOXE_DOCKER=host` runs the cluster in that machine's own Docker instead of a Lima VM's: `hack/env.sh` then exports the current `DOCKER_HOST` (or the default socket), `VM` stays `boxe`, and `hack/kind-up.sh` and the other cluster scripts run as they are. `hack/lima-up.sh` does nothing, so `make cluster-up` works, but the host must have what it sets up in a VM: `/dev/kvm` open to the kind nodes, the huge pages and kind's inotify limits. The [`e2e` and `fresh-cluster` workflows](ci.md) run that way. Never set it on a Mac, where the host's Docker is Docker Desktop.

```sh
make cluster-up VM=boxe2
eval "$(VM=boxe2 hack/env.sh)"
```

### Cluster locks

Whoever owns a cluster (a gate, a long e2e run) holds that VM's lock. `hack/cluster-lock.sh` manages it:

```sh
hack/cluster-lock.sh status                              # owner, or "free"
hack/cluster-lock.sh path                                # this VM's lock path
hack/cluster-lock.sh run my-change make gate             # take the lock, run, release
VM=boxe2 hack/cluster-lock.sh run my-change make gate VM=boxe2
```

A held lock fails at once with status 75, unless `BOXE_LOCK_WAIT` gives seconds to wait. Several sessions may share one machine: stop your own processes by PID, never by pattern (`pkill 'make gate'` would kill another session's gate).

### Cluster facts

- **RuntimeClass `kata-qemu`.** Locally Sandboxes run on Kata's Go runtime with QEMU and huge-page-backed Guest memory, because kata-deploy ships Cloud Hypervisor for amd64 only and the Rust runtime cannot use huge pages.
- **Every Sandbox sets a memory limit.** Kata sizes the VM from it.
- **Leave the `substrate` cluster alone.** Docker Desktop hosts an unrelated kind cluster named `substrate`. Do not touch it or the default Docker context.
- **Images are arm64 locally.** Release images are built for arm64 and amd64.
- **Docker in the Guest** needs a block-backed filesystem for `/var/lib/docker`, since overlayfs cannot sit on virtio-fs; the base image loop-mounts an ext4 image from an emptyDir.

## Make targets

| Target | What it does |
|---|---|
| `make build` | Builds every binary under `cmd/` for `linux/$(ARCH)` into `bin/linux_$(ARCH)/`. |
| `make test` | `make render`, `make chart-test`, then `go test ./...`: unit tests, envtest suites, and the example check (every example policy passes its tests and lints clean). |
| `make render` | Renders the chart as `make deploy` installs it (`deploy/kind/boxe-values.yaml`) into `bin/chart/boxe/templates/`, one file per template. The Go tests that hold the install to the code read these files, so run it after changing the chart, before `go test`. |
| `make chart-test` | The chart's `helm-unittest` suites (`deploy/charts/boxe/tests/`): values schema, namespace, settings and their guard, images, placement, init Jobs, OIDC, the values files, the gateways' Envoy files and the trust domain in them, the rendered-backend and Sandbox owner admission policies. Needs the plugin at the version the Makefile pins. |
| `make policy-test` | The same example check through the `boxectl` binary: `boxectl test` and `boxectl lint --fail-on warning`. |
| `make lint` | `helm lint --strict` of the chart (`make chart-lint`), `gofmt` check, `go vet`, golangci-lint for `GOOS=linux` (`.golangci.yaml`) and shellcheck (Docker). |
| `make lint-workflows` | actionlint and zizmor's pedantic audit of `.github/` (Docker). |
| `make verify` | Regenerates (`make generate proto`), runs `go mod tidy`, and fails if anything changed. |
| `make vulncheck` | govulncheck: known vulnerabilities on the code paths boxe calls. |
| `make generate` | Deepcopy code, the CRDs in `deploy/charts/boxe/crds/`, the non-pruning markers on the policy CRDs (`hack/crd-preserve`) and both schema sentinel manifests (`hack/schema-sentinel`). Commit the output. |
| `make proto` | `buf lint` and regenerate the gRPC code (committed). |
| `make console-ui` | Builds `web/console` with Vite into `internal/console/ui/dist` (committed and embedded, so `go build` needs no Node). A test fails when the recorded source hash is stale. |
| `make images` | Builds each component image `boxe/<name>:dev` and pushes it to the VM's registry as `localhost:5001/boxe/<name>:dev` (`hack/image-push.sh`). |
| `make sandbox-base-image` | Builds the Guest base image and pushes it as `localhost:5001/boxe/sandbox-base:dev`. |
| `make release VERSION=<semver>` | Builds and pushes a release: every component image and the Guest base image for `linux/amd64` and `linux/arm64`, then the chart with `version` and `appVersion` set (`hack/release.sh`); see [Releases](#releases). |
| `make release-dry-run VERSION=<semver>` | The same builds and checks, pushing nothing. |
| `make registry-gc` | Deletes the registry's superseded builds (`hack/registry-up.sh gc`). |
| `make deploy` | Applies the chart's CRDs and installs it as Helm release `boxe` (`hack/helm-deploy.sh`), then restarts the components. `GATE_TIMING=production` installs the production fail-closed timings instead of the test ones (see [the gate](#the-gate)). |
| `make e2e` | Runs the e2e suites against the current deployment: the disruptive suites one by one, then the isolated ones in parallel (`E2E_PARALLEL`, default 4; `E2E_TIMEOUT`, default `120m`). `GATE_RUN=<regexp>` narrows it. |
| `make gate` | The verdict on a change: deploy, then the smoke e2e suites plus those the change touches; see below. |
| `make gate-full` | Deploy, then every e2e suite: on demand and before a release, with `GATE_TIMING=production`; see below. |
| `make fuzz` | Every native fuzz target for `FUZZTIME` each (default `60s`); `FUZZ=<pattern>` narrows. |
| `make cluster-up` / `cluster-down` | Create or delete the VM's kind cluster (and start the VM). |
| `make vm-up` / `vm-down` | Start or stop the Lima VM only. |

CI runs these targets in GitHub Actions; [CI](ci.md) says which run when. A `v*` tag runs the release workflow ([Releases](#releases)).

`boxe-install` is immutable. When a tree's settings differ from the cluster's, `make deploy` and `make gate` replace it and restart the kind nodes' kubelets, because a kubelet keeps its cached copy of an immutable ConfigMap while a pod on its node uses it.

## Releases

A release is a semantic version, `MAJOR.MINOR.PATCH` with an optional `-PRERELEASE`, tagged `v<version>`. `hack/release.sh` (`make release`) publishes it to one OCI registry, `RELEASE_REGISTRY`, by default `ghcr.io/<owner>/boxe` with `<owner>` this repository's GitHub owner:

| What | Where |
|---|---|
| Each component image (every `cmd/` binary but `boxectl`), `linux/amd64` and `linux/arm64` | `<registry>/<component>:<version>` |
| The Guest base image (`images/sandbox-base`), both platforms | `<registry>/sandbox-base:<version>` |
| The chart, `version` and `appVersion` set to the version, `image.registry` defaulting to the registry | `oci://<registry>/charts/boxe`, version `<version>` |

The script builds the binaries for both architectures with the version stamped in (`make build ARCH=...`), and the images with `docker buildx` for both platforms at once from `Dockerfile.release`, with `bin/` as the context (it holds `linux_<arch>/<binary>` for each architecture). `Dockerfile.release` builds the same image as the `Dockerfile` that `make images` and the e2e suites use, which takes one architecture's binary at its context's root. It packages the chart from a copy of `deploy/charts/boxe` and checks it before building anything: `helm lint --strict`, `version` and `appVersion`, and that the images it renders by default are exactly the component images this release builds, plus Envoy. Then it pushes the images, each with SLSA provenance and an SBOM attached, then the chart, and writes every pushed digest to `bin/release/<version>/digests.txt`. It refuses a tree with uncommitted changes. `RELEASE_PLATFORMS` narrows the platforms.

`make release-dry-run VERSION=<version>` does everything but push: the images are built for both platforms into the build cache only, and the packaged chart is left in `bin/release/<version>/`. It needs a buildx builder for both platforms; Docker Desktop's default builder works, with QEMU for the base image's foreign `RUN` steps. Run it on your workstation's Docker, not the test VMs'.

**Cutting a release.** Run `make gate-full GATE_TIMING=production` on the commit, then tag it and push the tag:

```sh
git tag -a v1.2.3 -m v1.2.3
git push origin v1.2.3
```

The tag runs `.github/workflows/release.yaml`. Job `check` runs the whole `ci` workflow on the tag with read-only access, the release build without its push included. Once it passes, job `release` runs `hack/release.sh` on the tag name, logged in to `ghcr.io` with the workflow's `GITHUB_TOKEN` (`packages: write`), then `cosign sign` keyless on every digest in `digests.txt`, images and chart, with the workflow's OIDC identity. The packaged chart and the digests are kept as the run's artifact. Every action the workflow uses is pinned by commit SHA, and the checkout keeps no credentials. GitHub creates each package private: boxe's packages are public, and a package a release pushes for the first time, such as a new component's, must be made public in its settings after that release.

## Testing

Test in layers, cheapest first. A security property is not done until the last layer shows it.

| Layer | Where | Run with |
|---|---|---|
| Unit | `*_test.go` beside the code. Decision code (`internal/policy`, `internal/ingresspolicy`, `internal/sigv4`, `internal/pathmatch`, `internal/sandboxrender`...) has no I/O and is tested directly. | `go test ./internal/...` |
| Chart | `deploy/charts/boxe/tests/*_test.yaml`: `helm-unittest` suites, what the chart renders for given values, and what it refuses. | `make chart-test` |
| Install against code | Go tests that hold the install to the code (flags, settings keys, RBAC, NetworkPolicies, Envoy configuration) read the chart as `make render` renders it, from `bin/chart/boxe/templates/`; templates with no template syntax (sentinels, admission policies) are read from the chart itself. | `make render`, then `go test ./...` |
| envtest | `*_envtest_test.go` and `api/v1alpha1/crd_test.go`: the CRDs, admission policies, watches and status writes against a real kube-apiserver 1.37.0. The binaries download once into setup-envtest's cache unless `KUBEBUILDER_ASSETS` is set; `-short` skips the CRD schema test. | `go test ./...` |
| Offline policy tests | Every EgressPolicy and IngressPolicy under `examples/` has a `<name>.tests.yaml` that `boxectl test` passes, using the gateways' own decision code. | `make policy-test` |
| Mutation runs | `hack/threat-mutations.sh` removes one mitigation at a time in a scratch copy and requires its guarding tests to fail. | `hack/threat-mutations.sh [-list] [ID...]` |
| Kernel rules | `hack/nft-test.sh` runs `internal/enforce`'s kernel tests in a throwaway network namespace on a kind node: the rule set, its exact check and ownership, and the bypass scan and quarantine. | `hack/nft-test.sh [NODE]` |
| e2e | `test/e2e/`, build tag `e2e`: Guests in Kata pods on kind, each security claim with its negative case. | `make e2e`, or `go test -tags e2e ./test/e2e/ -run <Suite> -count=1 -v` |
| Boot benchmark | `hack/bootbench`: Sandboxes started one after another on kind, each stage stamped as its watch event arrives (pod scheduled, VM up, main running, pod Ready, certificate issued, agent-sandbox Sandbox Ready, boxe Sandbox bound, certificate recorded, boxe Sandbox Ready), plus `boxectl sandbox create`'s wall clock; median, min and max. `BOOTBENCH_TRACE=1` prints every boxe Sandbox status change. Run it under the cluster lock on a quiet cluster, after deploying the tree it measures. | `hack/cluster-lock.sh run bench hack/bootbench.sh 10` |
| Fuzz | 25 native Go fuzz targets (matcher, signer, decoders, parsers). A crash leaves its input in the package's `testdata/fuzz/<Name>/`; commit it as a regression once fixed. | `make fuzz FUZZTIME=10m FUZZ=pathmatch` |

### The gate

`make gate` is the verdict on a change, and `make gate-full` the verdict on a release. Hold the cluster lock while either runs. Both first deploy this tree (`make gate-deploy`):

1. garbage-collects the VM's registry, then builds and pushes every component image and the Guest base image;
2. sets the kind nodes' kubelet `syncFrequency` to 10 s if it differs (`hack/kubelet-sync.sh`), so running pods' projected volumes follow their source sooner, then deletes the `boxe-e2e-` namespaces a finished or killed run left (`hack/e2e-clean.sh`): their Kata guests would hold the memory pool this run's Sandboxes need. `BOXE_E2E_KEEP=1` namespaces go too;
3. publishes the public roots (`hack/public-roots.sh`);
4. installs the chart as Helm release `boxe` (`hack/helm-deploy.sh`): applies its CRDs first, as Flux and Argo CD do, then upgrades the release with `deploy/kind/boxe-values.yaml` (plus `deploy/kind/timing-production.yaml` with `GATE_TIMING=production`), server-side with `--force-conflicts` and `--take-ownership`, so this tree's version replaces whatever another branch installed; replaces `boxe-install` when this tree's settings differ; then deletes NetworkPolicies this tree does not define (`hack/prune-netpol.sh`);
5. installs the e2e upstream CA (`hack/e2e-upstream-ca.sh`): one CA, made once and kept in Secret `boxe-system/boxe-e2e-upstream-ca`, that every e2e origin's certificate is signed with, and ConfigMap `boxe-egress-upstream-ca`, through which `boxe-egress` trusts it. `make deploy` runs it too;
6. restarts `GATE_RESTART` (every component but `boxe-identity` and `boxe-podcert`, which hold the CA signers) and waits for every rollout.

Then `make gate-full` runs every e2e suite in one `go test` run, as `make e2e` does. `make gate` runs the suites `hack/e2e-select.sh` picks from the paths changed since the merge base with `main`, committed or not:

- the **smoke suites**, one end-to-end proof from inside a Guest of each core claim (confinement and every verdict, credentials, ingress, admission, the Sandbox lifecycle), positive and negative;
- the suites each changed path maps to in `test/e2e/select.conf` (longest prefix wins), and every suite a changed `test/e2e` file defines;
- **every suite** when a changed path is in no line of the map, so a change is never under-tested because the map missed it;
- **none**, and no deploy, when only documentation changed.

`hack/e2e-select.sh -v` says why each suite is picked; `--paths a b` shows the pick for given paths; `--check` (run by `make gate`) fails when the map names a path or suite that no longer exists. A new package or chart file goes in the map with the suites that exercise it. `TestFailureModes` takes about 20 minutes, so only its own files and `internal/freshness` pick it; `make gate-full` runs it every time. `GATE_RUN=<regexp>` replaces the pick (`-run`).

**Two timings.** The kind cluster is installed with short fail-closed timings (`timing` in `deploy/kind/boxe-values.yaml`): every component's API client pings a silent connection after 5 s and drops it 5 s later (client-go's HTTP/2 health check, 30 s and 15 s by default), `boxe-node` and the gateways go stale after 10 s instead of 30 s, and the narrowing window is 30 s instead of 90 s. Under a one-way API block a gateway admits on its cache until it judges its view stale, at most its stale-after; the failure suite measures that and checks it stays inside both bounds. The timings change how long the failure tests wait, never whether boxe fails closed, and the suites that wait on them read the installed values. The test-timing run also shortens the Sandbox-to-Sandbox stream to 60 s. Use them to iterate. `GATE_TIMING=production` installs the production defaults (`deploy/kind/timing-production.yaml`), the timings the security claims are made for: **The verdict before a merge is `make gate`; the release verdict is `make gate-full GATE_TIMING=production`, which also runs whenever a maintainer wants every suite proved.** A `make gate-full` failure is fixed before the next merge.

### Parallel suites

The e2e suites share one cluster, so each is one of two kinds, named in a comment above its test function:

- **Disruptive**: it breaks or changes something others rely on. It blocks the API, kills, restarts, scales or re-renders a component, changes a cluster-wide object (a CRD, an admission binding, CoreDNS, a ClusterRole, nodes), or counts a gateway-wide metric. These run alone, one after another, first.
- **Isolated**: it works only in its own namespace and on its own cluster-scoped objects, and only reads what others share. These call `parallelSuite` and run together after the disruptive ones, up to `E2E_PARALLEL` at once.

| Kind | Suites |
|---|---|
| Disruptive | `TestAudit`, `TestAWSProvider`, `TestBoxeSandbox`, `TestCARotation`, `TestCARotationS2S`, `TestCredentialProvider`, `TestCredentialURIs`, `TestCredentialsProviderDown`, `TestDecisionLogFlood`, `TestEgressGatewayFailures`, `TestFailureModes`, `TestGateListenerGone`, `TestGatePhase2ProviderDown`, `TestGatePhase3`, `TestGatePhase4Shell`, `TestGuestTrust`, `TestHelmRelease`, `TestIngressCRDSkew`, `TestIngressGateway`, `TestNodeAgent`, `TestNodeStartupTaint`, `TestNodeTamper`, `TestProviderPinning`, `TestRoutesCRDSkew`, `TestSigV4`, `TestTunnel` |
| Isolated | `TestComponentIdentity`, `TestCredentials`, `TestDecisionLog`, `TestEgressGateway`, `TestGate`, `TestGatePhase2`, `TestGatePhase4`, `TestRoutes` (disruptive with `BOXE_E2E_ROTATION=1`), `TestConsole`, `TestCreatorStamp`, `TestDNSRelay`, `TestIngressDelivery`, `TestIngressPolicyStatus`, `TestPeople`, `TestSandboxCLI`, `TestSandboxClass`, `TestSandboxIdentity`, `TestSandboxLabel`, `TestSandboxPodAdmission`, `TestSandboxPool`, `TestSandboxToSandbox`, `TestSandboxToken`, `TestThreatMatrix` (disruptive in a red run, `BOXE_TM_DISABLE`), `TestTrustBundle` |

`TestProviderPinning` changes the install itself, because `boxe-egress` reads `credentialProviders` only at start: it installs a second selection through `hack/helm-deploy.sh` (which replaces the immutable `boxe-install` and restarts the kind nodes' kubelets) at the cluster's timings, restarts `boxe-egress` on it, and installs the shipped selection again before it ends, from its cleanup too after a failure; once the second selection was installed, the cleanup always restarts `boxe-egress` and reports an error unless every gateway pod pins the shipped service account. It needs `-timeout 30m` run alone (Go's 10-minute default kills the binary without running cleanups), and fails before a step when the step and the cleanup no longer fit before the deadline. A killed run leaves its second service account, able to read Secrets cluster-wide, which `hack/e2e-clean.sh` deletes; the gate's deploy then installs the shipped selection and the provider's service account again and restarts `boxe-egress`.

Kata guests take their memory from one huge-page pool the VM's nodes share (10 GiB): each guest uses 1 GiB plus its pod's memory limit, the scheduler does not see the pool, and a guest that finds it empty fails to start. So each isolated suite declares the most guest memory it holds at once and its namespaces, waits until that much of the pool is free, and gives it back only once its namespaces are deleted (`test/e2e/parallel_test.go`); Sandboxes someone left running count against the pool. A new suite is disruptive unless it is shown isolated; a new isolated suite declares its memory. Every e2e origin's certificate comes from the e2e upstream CA (`e2eOriginCert`), so no suite installs an upstream CA of its own. A suite whose Guest calls its own origin waits for the origin's Services to have ready endpoints (`waitServiceEndpoints`), not only for the origin pod to be Ready: until the EndpointSlice is published, `boxe-egress` finds the ClusterIP refusing connections and answers `503`.

### e2e switches

| Variable | Effect |
|---|---|
| `BOXE_E2E_KEEP=1` | Keep the test namespaces and Sandboxes after the run, for debugging. |
| `BOXE_E2E_REBOOT=1` | Run the node-reboot failure case (restarts a Sandbox node's container). Run it on a quiet cluster. |
| `BOXE_E2E_ROTATION=1` | Also exercise CA rotation in `TestComponentIdentity`. |
| `BOXE_E2E_S2S_SSE_SECONDS=<n>` | Length of the long server-sent-events stream between Sandboxes (at least 20; default 630). `make e2e` and `make gate` set 60 on test timings: only a stream of 600 s or more holds a silence longer than Envoy's 5-minute idle timeout, so the production-timing run is the one that shows it. |
| `BOXE_TM_DISABLE=kata\|token\|nft` | Run `TestThreatMatrix` with one mitigation removed, to show its rows fail without it. |
| `BOXE_E2E_GATE_REPORT=<dir>` | Write the gate suite's report there. |
| `BOXE_CNI=cilium` | The cluster's CNI is Cilium with legacy host routing (the `e2e-cilium` workflow): `hack/helm-deploy.sh` adds `deploy/kind/cilium-values.yaml`, and the suites expect what differs there (a pod's packet to a Sandbox is dropped at the veth, not in the forward chain; Cilium's programs sit behind boxe's). |
| `BOXE_E2E_KATA_POOL_MIB=<n>` | Kata pool memory the isolated suites may hold at once. By default it is measured when they start: the pool's size, less the guests already running outside the `boxe-e2e-` namespaces (a Sandbox left on the cluster), less 1 GiB. |

Two suites need extra cluster setup, done once per cluster:

- **People tests** (`TestPeople`, OIDC login at the Ingress Gateway): `hack/oidc-up.sh` deploys a test OIDC provider and makes the API server trust it. `hack/oidc-up.sh --down` restores the API server.
- **Audit-log checks** (`TestBoxeSandbox`, `TestSandboxCLI`): `hack/audit-up.sh` (part of `make cluster-up`) turns on the API server audit log for writes to Sandboxes and SandboxClaims, at metadata level, and restarts the API server when the policy changed since it last ran. `--down` removes it.

## Docs and the website

User docs live in `docs/`, developer docs in `docs/dev/`. Every page under `docs/` starts with front matter (`title`, `weight`, `description`) and then `# <Title>`. Link between files with relative Markdown links.

The website is Hugo with the Docsy theme, published to GitHub Pages. No Markdown is copied into `site/content/`: `tools/site-content` generates a stub per doc from its `sources` table, and the stub renders the file in place. A new doc under `docs/` must be in that table or set `docsite: false`, or the generator fails.

```sh
(cd site && npm ci)
hack/site.sh serve      # http://localhost:1313/boxe/, live reload
hack/site.sh build      # production build into site/public
hack/site.sh content    # regenerate the stubs only
```

You need Hugo extended, Go and npm. See [`site/README.md`](../../site/README.md).

## Reference code on this machine

- `/Users/samuel/src/github.com/agent-substrate/substrate` (Apache-2.0): the source of forked pieces (the local CA, the token keys and JWKS, the website tooling) and the model for the podcert signer. Keep licence headers and record each fork in [`NOTICE`](../../NOTICE).
- `/Users/samuel/src/github.com/ate-tooling/ate-gress` (MIT): the path matcher, policy engine and `ategressctl`, from which boxe copies `internal/pathmatch`, route compilation and the `boxectl` test-file format. A fix in either copy is carried to the other by hand. Changing that repository needs the user's go-ahead.
