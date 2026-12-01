# Binaries under cmd/ are built for linux/$(ARCH) into bin/linux_$(ARCH)/, each
# packaged as image boxe/<name>:dev and pushed to the VM's local registry as
# localhost:5001/boxe/<name>:dev, the name the kind manifests use
# (hack/registry-up.sh, hack/image-push.sh).
ARCH ?= $(shell go env GOARCH)
CMDS := $(notdir $(wildcard cmd/*))
# boxectl is a workstation and CI tool: built, never packaged as an image.
IMAGE_CMDS := $(filter-out boxectl,$(CMDS))
OUT := bin/linux_$(ARCH)
VERSION ?= $(shell git describe --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/samueltorres/boxe/internal/version.Version=$(VERSION)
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

.PHONY: build test policy-test lint fuzz generate proto console-ui images sandbox-base-image registry-gc deploy e2e gate cluster-up cluster-down vm-up vm-down

build:
	@mkdir -p $(OUT)
	CGO_ENABLED=0 GOOS=linux GOARCH=$(ARCH) go build -ldflags '$(LDFLAGS)' -o $(OUT)/ $(addprefix ./cmd/,$(CMDS))

# go test runs internal/ctl's TestExamples: every example policy under
# examples/ has a passing <name>.tests.yaml and lints clean. policy-test is
# the same check through the boxectl binary.
test:
	go test ./...

policy-test:
	go run ./cmd/boxectl test $$(find examples -name '*.tests.yaml' | sort)
	go run ./cmd/boxectl lint --fail-on warning -f examples/

# Every native fuzz target, FUZZTIME each (hack/fuzz.sh; FUZZ=pattern narrows).
FUZZTIME ?= 60s
fuzz:
	FUZZTIME=$(FUZZTIME) hack/fuzz.sh $(FUZZ)

lint:
	@test -z "$$(gofmt -l $$(git ls-files '*.go'))" || { gofmt -l $$(git ls-files '*.go'); echo "gofmt needed"; exit 1; }
	go vet ./...

# Deepcopy code in api/, the CRDs in deploy/crd/ and the EgressPolicy schema
# and IngressPolicy schema sentinels' manifests (D80, P5.6) are generated;
# commit the output. hack/crd-preserve makes the two policy CRDs' spec
# schemas non-pruning (D82): every object node under spec is marked
# x-kubernetes-preserve-unknown-fields.
CONTROLLER_GEN := go run sigs.k8s.io/controller-tools/cmd/controller-gen@v0.23.0
generate:
	$(CONTROLLER_GEN) object paths=./api/...
	$(CONTROLLER_GEN) crd paths=./api/... output:crd:artifacts:config=deploy/crd
	go run ./hack/crd-preserve deploy/crd/boxe.samueltorres.github.io_egresspolicies.yaml deploy/crd/boxe.samueltorres.github.io_ingresspolicies.yaml
	go run ./hack/schema-sentinel deploy/boxe/schema-sentinel.yaml deploy/boxe/ingress-schema-sentinel.yaml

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

images: build
	@eval "$$(hack/env.sh)"; for c in $(IMAGE_CMDS); do \
	  docker build -q --build-arg CMD=$$c -t boxe/$$c:dev -f Dockerfile $(OUT) >/dev/null && \
	  hack/image-push.sh boxe/$$c:dev || exit 1; done

# The Guest base image (images/sandbox-base), for linux/$(ARCH), pushed to
# the local registry.
sandbox-base-image:
	@eval "$$(hack/env.sh)"; docker build -q --platform linux/$(ARCH) -t boxe/sandbox-base:dev images/sandbox-base >/dev/null && \
	  hack/image-push.sh boxe/sandbox-base:dev

# Drop the registry's superseded :dev builds (hack/registry-up.sh gc). The
# gate runs it first: its caller holds the cluster lock, so nothing pushes
# meanwhile.
registry-gc:
	hack/registry-up.sh gc

# The namespace and the install settings. boxe-install is immutable, so a
# tree whose settings differ from the cluster's (a key added or removed, a
# value changed) replaces it: delete and create, the ConfigMap only
# (the selector keeps the namespace out). While it is missing the
# boxe-sandbox-pod policy refuses every pod, so this is one command. A
# kubelet keeps its copy of an immutable ConfigMap while a pod on its node
# references it, so a pod started after the replace could still get the old
# copy ("couldn't find key"): the kind nodes' kubelets are restarted, which
# drops the cache and leaves running pods alone.
# P5.9 removed boxe-credprovider-aws's ClusterRole (static AWS keys are
# boxe-credprovider-k8s's, D93); kubectl apply does not delete it.
PRUNE_RBAC = kubectl --context $(CTX) delete clusterrolebinding,clusterrole boxe-credprovider-aws --ignore-not-found && \
	kubectl --context $(CTX) delete crd credentialproviders.boxe.samueltorres.github.io credentialgrants.boxe.samueltorres.github.io --ignore-not-found
SETTINGS := deploy/boxe/namespace.yaml
SETTINGS_CM := -l app.kubernetes.io/part-of=boxe
APPLY_SETTINGS = kubectl --context $(CTX) apply -f $(SETTINGS) 2>/dev/null || \
	{ kubectl create --dry-run=client -o yaml -f $(SETTINGS) $(SETTINGS_CM) | kubectl --context $(CTX) replace --force -f - && \
	  kubectl --context $(CTX) apply -f $(SETTINGS) && \
	  eval "$$(hack/env.sh)" && for n in $$(kind get nodes --name boxe); do docker exec $$n systemctl restart kubelet; done && \
	  kubectl --context $(CTX) wait --for=condition=Ready node --all --timeout=180s; }

# Install order (D80, P5.7): the CRDs, then the schema sentinels, then the
# rest. boxe-egress denies all egress, and boxe-ingress refuses all ingress,
# until its sentinel is listed intact.
SENTINEL := deploy/boxe/schema-sentinel.yaml deploy/boxe/ingress-schema-sentinel.yaml
deploy:
	$(APPLY_SETTINGS)
	$(PRUNE_RBAC)
	kubectl --context $(CTX) apply --server-side -f deploy/crd/
	kubectl --context $(CTX) wait --for=condition=Established crd --all --timeout=60s
	kubectl --context $(CTX) apply $(addprefix -f ,$(SENTINEL))
	kubectl --context $(CTX) apply -f deploy/boxe/
	kubectl --context $(CTX) -n boxe-system rollout restart daemonset,deployment >/dev/null 2>&1 || true

e2e:
	go test -tags e2e ./test/e2e/... -count=1 -v -timeout 40m

# The phase 1 verdict (P1.G): build and push every image (the base image
# too), publish the public roots, apply the manifests, restart GATE_RESTART
# so they run the new images, then run the gate suite (test/e2e/gate_test.go)
# and every other e2e suite in one go test run. boxe-identity and
# boxe-podcert are not restarted by default (they hold the CAs' signers; add
# them to GATE_RESTART for a full redeploy). GATE_RUN narrows the go test run
# (-run), e.g. GATE_RUN=TestTunnel to prove a fresh cluster; the verdict is
# the run without it.
# The Credential Providers hold no CA signer and run this tree's images
# (P5.9 changed their API), so they are restarted too.
GATE_RUN ?=
GATE_RESTART ?= ds/boxe-node deploy/boxe-egress deploy/boxe-controller deploy/boxe-ingress deploy/boxe-credprovider-k8s deploy/boxe-credprovider-aws
gate: registry-gc images sandbox-base-image
	hack/public-roots.sh
	$(APPLY_SETTINGS)
	$(PRUNE_RBAC)
	# The gate owns the shared cluster for its run (callers hold the cluster
	# lock): force the CRDs to this tree's version, even over a newer one
	# another branch applied, and recreate the init Jobs, whose templates are
	# immutable. The Jobs are idempotent: they never overwrite an existing CA.
	kubectl --context $(CTX) apply --server-side --force-conflicts -f deploy/crd/
	kubectl --context $(CTX) wait --for=condition=Established crd --all --timeout=60s
	kubectl --context $(CTX) apply $(addprefix -f ,$(SENTINEL))
	kubectl --context $(CTX) -n boxe-system delete job boxe-podcert-init boxe-identity-init boxe-egress-init boxe-ingress-init --ignore-not-found --wait=true
	kubectl --context $(CTX) apply -f deploy/boxe/
	CTX=$(CTX) hack/prune-netpol.sh
	kubectl --context $(CTX) -n boxe-system rollout restart $(GATE_RESTART)
	for d in ds/boxe-node deploy/boxe-egress deploy/boxe-controller deploy/boxe-ingress deploy/boxe-identity deploy/boxe-podcert deploy/boxe-credprovider-k8s deploy/boxe-credprovider-aws; do \
	  kubectl --context $(CTX) -n boxe-system rollout status $$d --timeout=300s || exit 1; done
	go test -tags e2e ./test/e2e/... -count=1 -v -timeout 150m $(if $(GATE_RUN),-run '$(GATE_RUN)')

vm-up:
	hack/lima-up.sh

vm-down:
	limactl stop $(VM)

cluster-up: vm-up
	hack/kind-up.sh
	hack/kata-up.sh
	hack/agent-sandbox-up.sh
	hack/audit-up.sh

cluster-down:
	hack/kind-down.sh
