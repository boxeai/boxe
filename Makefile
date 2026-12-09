# Binaries under cmd/ are built for linux/$(ARCH) into bin/linux_$(ARCH)/, each
# packaged as image boxe/<name>:dev and pushed to the VM's local registry as
# localhost:5001/boxe/<name>:dev, the boxe chart's default images
# (hack/registry-up.sh, hack/image-push.sh).
ARCH ?= $(shell go env GOARCH)
CMDS := $(notdir $(wildcard cmd/*))
# boxectl is a workstation and CI tool: built, never packaged as an image.
IMAGE_CMDS := $(filter-out boxectl,$(CMDS))
OUT := bin/linux_$(ARCH)
VERSION ?= $(shell git describe --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/boxeai/boxe/internal/version.Version=$(VERSION)
# VM picks the Lima VM, so two gates can run at once, one per VM. Every VM
# holds a kind cluster named boxe, context kind-boxe; a VM other than boxe
# keeps it in its own kubeconfig, ~/.kube/boxe-$(VM).config (hack/env.sh), and
# its own cluster lock, /tmp/boxe-cluster-$(VM).lock (hack/cluster-lock.sh).
VM ?= boxe
export VM
ifneq ($(VM),boxe)
export KUBECONFIG := $(HOME)/.kube/boxe-$(VM).config
else ifneq ($(findstring /.kube/boxe-,$(KUBECONFIG)),)
$(error VM=boxe but KUBECONFIG=$(KUBECONFIG) is another VM's; unset one of them)
endif
CTX := kind-boxe

.PHONY: release release-dry-run build test render policy-test lint chart-lint chart-test lint-workflows vulncheck verify fuzz generate proto console-ui console-test images sandbox-base-image registry-gc deploy e2e gate gate-full gate-deploy cluster-up cluster-down vm-up vm-down

build:
	@mkdir -p $(OUT)
	CGO_ENABLED=0 GOOS=linux GOARCH=$(ARCH) go build -ldflags '$(LDFLAGS)' -o $(OUT)/ $(addprefix ./cmd/,$(CMDS))

# go test runs internal/ctl's TestExamples: every example policy under
# examples/ has a passing <name>.tests.yaml and lints clean. policy-test is
# the same check through the boxectl binary. Tests that hold the install to
# the code read the chart as make render renders it, so test renders it
# first; then the chart's own suites run (chart-test).
test: render chart-test
	go test ./...

# The boxe chart rendered as make deploy installs it (the kind values), one
# file per template under $(RENDERED)/boxe/templates/, for go test.
RENDERED := bin/chart
render:
	@rm -rf $(RENDERED)
	$(HELM) template boxe deploy/charts/boxe --namespace boxe-system -f deploy/kind/boxe-values.yaml --output-dir $(RENDERED) >/dev/null

policy-test:
	go run ./cmd/boxectl test $$(find examples -name '*.tests.yaml' | sort)
	go run ./cmd/boxectl lint --fail-on warning -f examples/

# Every native fuzz target, FUZZTIME each (hack/fuzz.sh; FUZZ=pattern narrows).
FUZZTIME ?= 60s
fuzz:
	FUZZTIME=$(FUZZTIME) hack/fuzz.sh $(FUZZ)

# Linters run at pinned versions: golangci-lint (.golangci.yaml) for linux,
# where every component runs, and the shell scripts through shellcheck in
# Docker. lint-workflows checks .github/: actionlint (whose image bundles
# shellcheck for run: blocks) and zizmor's pedantic audit, both in Docker.
# CI runs all three.
TOOLS := $(CURDIR)/bin/tools
GOLANGCI_LINT_VERSION := v2.15.0
GOLANGCI_LINT := $(TOOLS)/golangci-lint-$(GOLANGCI_LINT_VERSION)
SHELLCHECK := docker run --rm -v "$(CURDIR):/mnt:ro" -w /mnt koalaman/shellcheck:v0.11.0
ACTIONLINT := docker run --rm -v "$(CURDIR):/repo:ro" -w /repo rhysd/actionlint:1.7.12
ZIZMOR := docker run --rm -v "$(CURDIR):/src:ro" -w /src ghcr.io/zizmorcore/zizmor:1.18.0
GOVULNCHECK := go run golang.org/x/vuln/cmd/govulncheck@v1.8.0

$(GOLANGCI_LINT):
	GOBIN=$(TOOLS) go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)
	mv $(TOOLS)/golangci-lint $@

lint: chart-lint $(GOLANGCI_LINT)
	@test -z "$$(gofmt -l $$(git ls-files '*.go'))" || { gofmt -l $$(git ls-files '*.go'); echo "gofmt needed"; exit 1; }
	go vet ./...
	GOOS=linux $(GOLANGCI_LINT) run ./...
	$(SHELLCHECK) $$(git ls-files '*.sh')

lint-workflows:
	$(ACTIONLINT)
	$(ZIZMOR) --persona pedantic --offline .github

# Known vulnerabilities in the code paths boxe calls, in its modules and in
# the Go toolchain go.mod pins.
vulncheck:
	$(GOVULNCHECK) ./...

# Fails when generated code, the CRDs or the gRPC code are stale, or go.mod
# is untidy: regenerates them all and compares with the commit.
verify: generate proto
	go mod tidy
	@git diff --exit-code -- api deploy/charts/boxe go.mod go.sum || \
	  { echo "generated files or go.mod are stale: run make generate proto && go mod tidy, and commit the result"; exit 1; }

# The Helm chart (deploy/charts/boxe), strictly, as installed: in
# boxe-system, with its defaults and with the kind values.
HELM ?= helm
chart-lint:
	$(HELM) lint --strict --namespace boxe-system deploy/charts/boxe
	$(HELM) lint --strict --namespace boxe-system deploy/charts/boxe -f deploy/kind/boxe-values.yaml

# The chart's helm-unittest suites (deploy/charts/boxe/tests). Needs the
# plugin at HELM_UNITTEST_VERSION:
#   helm plugin install https://github.com/helm-unittest/helm-unittest --version $(HELM_UNITTEST_VERSION) --verify=false
HELM_UNITTEST_VERSION := v1.3.0
chart-test:
	@$(HELM) plugin list | grep -q '^unittest[[:space:]]*$(HELM_UNITTEST_VERSION:v%=%)[[:space:]]' || \
	  { echo "helm-unittest $(HELM_UNITTEST_VERSION) is needed: helm plugin install https://github.com/helm-unittest/helm-unittest --version $(HELM_UNITTEST_VERSION) --verify=false"; exit 1; }
	$(HELM) unittest deploy/charts/boxe

# Deepcopy code in api/, the CRDs (the boxe chart's crds/) and the
# EgressPolicy schema
# and IngressPolicy schema sentinels' manifests are generated;
# commit the output. hack/crd-preserve makes the two policy CRDs' spec
# schemas non-pruning: every object node under spec is marked
# x-kubernetes-preserve-unknown-fields.
CRDS := deploy/charts/boxe/crds
CONTROLLER_GEN := go run sigs.k8s.io/controller-tools/cmd/controller-gen@v0.23.0
generate:
	$(CONTROLLER_GEN) object paths=./api/...
	$(CONTROLLER_GEN) crd paths=./api/... output:crd:artifacts:config=$(CRDS)
	go run ./hack/crd-preserve $(CRDS)/boxe.boxeai.github.io_egresspolicies.yaml $(CRDS)/boxe.boxeai.github.io_ingresspolicies.yaml
	go run ./hack/schema-sentinel deploy/charts/boxe/templates/schema-sentinel.yaml deploy/charts/boxe/templates/ingress-schema-sentinel.yaml

# Lint the gRPC contracts under api/proto and regenerate their Go code (committed).
BUF := go run github.com/bufbuild/buf/cmd/buf@v1.75.0
proto:
	$(BUF) lint
	$(BUF) generate

# The console page (docs/dev/design-decisions.md, "The console is a local
# web UI"): web/console built with Vite into internal/console/ui/dist,
# which is committed and embedded in boxectl.
console-ui:
	cd web/console && npm ci && npm run build

console-test:
	cd web/console && npm ci && npm test

images: build
	@eval "$$(hack/env.sh)"; for c in $(IMAGE_CMDS); do \
	  docker build -q --build-arg CMD=$$c -t boxe/$$c:dev -f Dockerfile $(OUT) >/dev/null && \
	  hack/image-push.sh boxe/$$c:dev || exit 1; done

# The Guest base image (images/sandbox-base), for linux/$(ARCH), pushed to
# the local registry.
sandbox-base-image:
	@eval "$$(hack/env.sh)"; docker build -q --platform linux/$(ARCH) -t boxe/sandbox-base:dev images/sandbox-base >/dev/null && \
	  hack/image-push.sh boxe/sandbox-base:dev

# A release (hack/release.sh, docs/dev/README.md#releases): every component
# image and the Guest base image for linux/amd64 and linux/arm64, tagged
# <registry>/<name>:<version>, and the chart with version and appVersion set,
# pushed to RELEASE_REGISTRY (default ghcr.io/<owner>/boxe, from the
# repository). VERSION is the release's semver, e.g. VERSION=v1.2.3.
# release-dry-run builds and packages the same, checks the chart's images,
# and pushes nothing.
# VERSION reaches the script through the environment, never spliced into
# the shell command.
release release-dry-run: export VERSION := $(VERSION)
release:
	hack/release.sh "$$VERSION"

release-dry-run:
	hack/release.sh --dry-run "$$VERSION"

# Drop the registry's superseded :dev builds (hack/registry-up.sh gc). The
# gate runs it first: its caller holds the cluster lock, so nothing pushes
# meanwhile.
registry-gc:
	hack/registry-up.sh gc

# boxe-credprovider-aws's ClusterRole (static AWS keys are
# boxe-credprovider-k8s's) and two CRDs are gone; installs from before the charts
# may still hold them, and no release owns them.
PRUNE_RBAC = kubectl --context $(CTX) delete clusterrolebinding,clusterrole boxe-credprovider-aws --ignore-not-found && \
	kubectl --context $(CTX) delete crd credentialproviders.boxe.boxeai.github.io credentialgrants.boxe.boxeai.github.io --ignore-not-found

# The fail-closed timings the kind cluster is installed with: test (the
# short ones in deploy/kind/boxe-values.yaml, for iterating) or production
# (the defaults, deploy/kind/timing-production.yaml; the verdict before a
# merge).
GATE_TIMING ?= test

# How many e2e suites that share nothing run at once, after the suites that
# break the cluster on purpose have run one by one. Each suite also holds its
# Sandboxes' share of the VM's 10 GiB Kata memory pool while it runs
# (test/e2e/parallel_test.go), so this bounds CPU, not memory.
E2E_PARALLEL ?= 4
E2E_TIMEOUT ?= 120m
# On test timings the Sandbox-to-Sandbox stream lasts 60 s instead of 630 s
# (its 330 s silence is what outlasts Envoy's 5-minute idle timeout, so only
# the production-timing run shows that). Set BOXE_E2E_S2S_SSE_SECONDS to
# override.
BOXE_E2E_S2S_SSE_SECONDS ?= $(if $(filter test,$(GATE_TIMING)),60,)
export BOXE_E2E_S2S_SSE_SECONDS
E2E = go test -tags e2e ./test/e2e/ -count=1 -v -parallel $(E2E_PARALLEL) -timeout $(E2E_TIMEOUT)

# Install the chart as Helm release boxe (hack/helm-deploy.sh): the CRDs
# first, then the release with deploy/kind/boxe-values.yaml, replacing
# boxe-install when this tree's settings differ. Then restart the components so they run the
# images last pushed.
deploy:
	$(PRUNE_RBAC)
	CTX=$(CTX) BOXE_TIMING=$(GATE_TIMING) hack/helm-deploy.sh
	CTX=$(CTX) hack/e2e-upstream-ca.sh
	kubectl --context $(CTX) -n boxe-system rollout restart daemonset,deployment >/dev/null 2>&1 || true

e2e:
	$(E2E) $(if $(value GATE_RUN),-run '$(value GATE_RUN)')

# The verdict on a change: make gate. It builds and pushes every image (the
# base image too), publishes the public roots, installs the chart, restarts
# GATE_RESTART so they run the new images (gate-deploy), then runs the e2e
# suites hack/e2e-select.sh picks: the smoke suites plus those the changed
# paths map to (test/e2e/select.conf); every suite if a changed path is not
# in the map, none if only documentation changed. make gate-full runs every
# suite; run it on demand and before a release, with GATE_TIMING=production.
# GATE_RUN narrows either run (-run), e.g. GATE_RUN='^TestTunnel$' (read
# unexpanded, so a $ needs no doubling).
# boxe-identity and boxe-podcert are not restarted by default (they hold the
# CAs' signers; add them to GATE_RESTART for a full redeploy).
GATE_RUN ?=
GATE_RESTART ?= ds/boxe-node deploy/boxe-egress deploy/boxe-controller deploy/boxe-ingress deploy/boxe-credprovider-k8s deploy/boxe-credprovider-aws
gate:
	@hack/e2e-select.sh --check
	@sel='$(value GATE_RUN)'; [ -n "$$sel" ] || sel="$$(hack/e2e-select.sh -v)"; \
	if [ "$$sel" = none ]; then echo "make gate: only documentation changed; no e2e suite to run"; exit 0; fi; \
	$(MAKE) gate-deploy && \
	if [ "$$sel" = all ]; then $(E2E); else $(E2E) -run "$$sel"; fi

gate-full: gate-deploy
	$(E2E) $(if $(value GATE_RUN),-run '$(value GATE_RUN)')

gate-deploy: registry-gc images sandbox-base-image
	CTX=$(CTX) hack/kubelet-sync.sh
	CTX=$(CTX) hack/e2e-clean.sh
	hack/public-roots.sh
	$(PRUNE_RBAC)
	# The gate owns the cluster for its run (callers hold the cluster lock):
	# hack/helm-deploy.sh forces the CRDs and every object to this tree's
	# version, even over a newer one another branch installed. Each init Job
	# is named by a hash of its spec, so a changed one runs again.
	CTX=$(CTX) BOXE_TIMING=$(GATE_TIMING) hack/helm-deploy.sh
	CTX=$(CTX) hack/prune-netpol.sh
	CTX=$(CTX) hack/e2e-upstream-ca.sh
	kubectl --context $(CTX) -n boxe-system rollout restart $(GATE_RESTART)
	for d in ds/boxe-node deploy/boxe-egress deploy/boxe-controller deploy/boxe-ingress deploy/boxe-identity deploy/boxe-podcert deploy/boxe-credprovider-k8s deploy/boxe-credprovider-aws; do \
	  kubectl --context $(CTX) -n boxe-system rollout status $$d --timeout=300s || exit 1; done

vm-up:
	hack/lima-up.sh

vm-down:
	limactl stop $(VM)

cluster-up: vm-up
	hack/kind-up.sh
	hack/kata-up.sh
	hack/agent-sandbox-up.sh
	hack/cert-manager-up.sh
	hack/audit-up.sh

cluster-down:
	hack/kind-down.sh
