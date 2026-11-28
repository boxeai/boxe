.PHONY: cluster-up cluster-down vm-up vm-down

vm-up:
	hack/lima-up.sh

vm-down:
	limactl stop boxe

cluster-up: vm-up
	hack/kind-up.sh

cluster-down:
	hack/kind-down.sh
