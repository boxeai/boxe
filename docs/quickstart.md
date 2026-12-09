---
title: Quickstart
weight: 2
estimated_time: 30 minutes
description: Bring up boxe on a local kind cluster, create a Sandbox, test allowed and denied egress, and run a model-API agent with injected credentials.
---

# Quickstart

Bring up boxe on a local kind cluster inside a Lima VM, launch a Sandbox, verify allowed vs. denied egress from inside the Guest, and in [part 2](#part-2-your-first-agent) call Anthropic's API with a key that never enters the VM. Run all commands from the repository root.

## Before you start

- macOS on Apple silicon (Kata uses `/dev/kvm` inside a Lima VM with `kata-qemu`), ~6 CPUs, 18 GiB RAM, 100 GiB disk (`BOXE_LIMA_CPUS`, `BOXE_LIMA_MEMORY`, `BOXE_LIMA_DISK`).
- [Lima](https://lima-vm.io/), [kind](https://kind.sigs.k8s.io/), `kubectl`, Docker CLI, and Go.

## Part 1: your first Sandbox

### 1. Create the cluster

```shell
make cluster-up
eval "$(hack/env.sh)"
```

`make cluster-up` starts the Lima VM `boxe`, creates kind cluster `boxe` with Cilium, and installs Kata, agent-sandbox, cert-manager, and API audit logging (idempotent). `hack/env.sh` points `DOCKER_HOST` at the VM. Always pass `--context kind-boxe`:

```shell
kubectl --context kind-boxe get nodes
```

### 2. Install boxe

```shell
make images              # build and push component images to the VM's registry
make sandbox-base-image  # build and push the Guest base image
hack/public-roots.sh     # publish Mozilla public CA roots for Guests
make deploy              # install CRDs and the boxe Helm chart
```

Wait for rollouts and build `boxectl`:

```shell
for d in ds/boxe-node deploy/boxe-podcert deploy/boxe-identity deploy/boxe-controller \
         deploy/boxe-egress deploy/boxe-ingress deploy/boxe-credprovider-k8s deploy/boxe-credprovider-aws; do
  kubectl --context kind-boxe -n boxe-system rollout status $d --timeout=300s
done
go build -o bin/boxectl ./cmd/boxectl && export PATH="$PWD/bin:$PATH"
```

### 3. Check the policy offline

[`examples/quickstart/egress-policy.yaml`](../examples/quickstart/egress-policy.yaml) allows `GET`/`HEAD` to `example.com` and `tlsPassthrough` to `www.example.org`:

```yaml
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: EgressPolicy
metadata: {name: quickstart, namespace: quickstart}
spec:
  sandboxSelector:
    matchLabels: {boxe.dev/class: quickstart}
  rules:
  - https:
      hosts: [example.com]
      routes:
      - methods: [GET, HEAD]
  - tlsPassthrough:
      hosts: [www.example.org]
      ports: [443]
```

Evaluate it offline with the gateway's own engine:

```shell
boxectl explain -f examples/quickstart/egress-policy.yaml -n quickstart \
  -l boxe.dev/class=quickstart POST https://example.com/
```

```text
decision      deny
verdict       Deny
reason        NoMatchingRoute: the host is Inspected and no route of its rules allows the method and path
```

Run its offline test suite:

```shell
boxectl test examples/quickstart/egress-policy.tests.yaml
```

### 4. Create a Sandbox

Apply [`examples/quickstart/namespace.yaml`](../examples/quickstart/namespace.yaml) (Team namespace `quickstart` labelled `boxe.dev/team: "true"`, `SandboxClass` `quickstart`, and the RBAC `use` grant) and the policy:

```shell
kubectl --context kind-boxe apply -f examples/quickstart/namespace.yaml -f examples/quickstart/egress-policy.yaml
kubectl --context kind-boxe get sandboxclasses.boxe.boxeai.github.io quickstart
```

Create the Sandbox (first start pulls the image and boots a VM; [`examples/quickstart/sandbox.yaml`](../examples/quickstart/sandbox.yaml) is the YAML equivalent):

```shell
boxectl sandbox create demo --class quickstart -n quickstart --context kind-boxe -- sleep infinity
```

### 5. One allowed request, one denied

Allowed (`GET` matches the route; `curl` trusts the gateway's MITM CA automatically via the Guest trust bundle):

```shell
boxectl sandbox exec demo -n quickstart --context kind-boxe -- \
  curl -sS -o /dev/null -w '%{http_code}\n' https://example.com/
```

```text
200
```

Denied by route (`POST` is not allowed):

```shell
boxectl sandbox exec demo -n quickstart --context kind-boxe -- \
  curl -sS -X POST -o /dev/null -w '%{http_code} %header{boxe-deny-reason}\n' https://example.com/
```

```text
403 route_not_matched
```

Uncovered host (blocked at DNS with `NXDOMAIN`):

```shell
boxectl sandbox exec demo -n quickstart --context kind-boxe -- curl -sS -m 10 https://www.google.com/
```

```text
curl: (6) Could not resolve host: www.google.com
```

### 6. Read the decision event for the deny

Read across all `boxe-egress` replicas:

```shell
for p in $(kubectl --context kind-boxe -n boxe-system get pods -l app.kubernetes.io/name=boxe-egress -o name); do
  kubectl --context kind-boxe -n boxe-system logs "$p" -c extproc --since=10m
done | grep '"boxe.decision"' | grep '/ns/quickstart/sandbox/demo"' | grep '"reason":"route_not_matched"'
```

The event records `"stage":"request"`, `"decision":"deny"`, `"reason":"route_not_matched"`, SPIFFE ID, policy/rule, method, and path (see [Decision events](reference/decision-events.md)). DNS denials appear in `boxe-node` logs under `"stage":"dns"`.

### 7. Clean up

```shell
boxectl sandbox delete demo -n quickstart --context kind-boxe
kubectl --context kind-boxe delete -f examples/quickstart/egress-policy.yaml -f examples/quickstart/namespace.yaml
```

Keep the cluster for part 2. Tear down later with:

```shell
make cluster-down   # delete the kind cluster
make vm-down        # stop the Lima VM
```

## Part 2: your first agent

Run a harness calling Anthropic's Messages API where the Guest holds only a Placeholder and `boxe-egress` injects `$ANTHROPIC_API_KEY` from a Kubernetes Secret. Files live in [`examples/model-agent/`](../examples/model-agent/).

### 1. The Team and the class

Create namespace `research`, Team RBAC, and `SandboxClass` `model-agent` (sets `ANTHROPIC_API_KEY=placeholder-not-a-key`):

```shell
kubectl --context kind-boxe apply -f examples/model-agent/team.yaml -f examples/model-agent/class.yaml
```

### 2. The key and the grant

Create Secret `research/anthropic` and the `k8s` provider namespace policy granting `research` access to its own Secrets, then restart `boxe-credprovider-k8s`:

```shell
sed "s/REPLACE-ME-with-your-anthropic-api-key/$ANTHROPIC_API_KEY/" examples/model-agent/credential.yaml \
  | kubectl --context kind-boxe apply -f -
kubectl --context kind-boxe -n boxe-system rollout restart deployment/boxe-credprovider-k8s
kubectl --context kind-boxe -n boxe-system rollout status deployment/boxe-credprovider-k8s --timeout=300s
```

### 3. The policy

Test, lint, and apply [`examples/model-agent/egress-policy.yaml`](../examples/model-agent/egress-policy.yaml) (allows only `POST /v1/messages` and `/v1/messages/count_tokens` on `api.anthropic.com` with `x-api-key` replaced from `boxe-secret://k8s.boxe.dev/research/anthropic/api-key`):

```shell
boxectl test examples/model-agent/egress-policy.tests.yaml
boxectl lint --fail-on warning -f examples/model-agent/egress-policy.yaml
kubectl --context kind-boxe apply -f examples/model-agent/egress-policy.yaml
kubectl --context kind-boxe -n research get egresspolicy model-agent
```

### 4. Create the Sandbox and look inside

```shell
boxectl sandbox create agent-1 --class model-agent -n research --context kind-boxe
boxectl sandbox shell agent-1 -n research --context kind-boxe
```

Inside the Guest shell:

```shell
echo "$ANTHROPIC_API_KEY"
# placeholder-not-a-key

curl -s -o /dev/null -w '%{http_code} %header{boxe-deny-reason}\n' \
  -H "x-api-key: $ANTHROPIC_API_KEY" https://api.anthropic.com/v1/models
# 403 route_not_matched: the host is allowed, this path is not

exit
```

### 5. Run the harness

Copy [`harness.py`](../examples/model-agent/harness.py) as an argument (avoid piping via `exec -i`: Kata exec with non-TTY stdin drops output after EOF) and run it:

```shell
boxectl sandbox exec agent-1 -n research --context kind-boxe -- \
  sh -c 'printf "%s" "$1" > /tmp/harness.py' - "$(cat examples/model-agent/harness.py)"
boxectl sandbox exec agent-1 -n research --context kind-boxe -- \
  python3 /tmp/harness.py "Say hello in five words."
```

### 6. See that the key never entered the Guest

Inspect the decision event — it logs the Credential URI and `"injected":true`, never the secret value:

```shell
for p in $(kubectl --context kind-boxe -n boxe-system get pods -l app.kubernetes.io/name=boxe-egress -o name); do
  kubectl --context kind-boxe -n boxe-system logs "$p" -c extproc --since=10m
done | grep '"boxe.decision"' | grep '/ns/research/sandbox/agent-1"' | grep '"reason":"rule_matched"'
```

### 7. Clean up

```shell
boxectl sandbox delete agent-1 -n research --context kind-boxe
kubectl --context kind-boxe delete -f examples/model-agent/egress-policy.yaml -f examples/model-agent/class.yaml
kubectl --context kind-boxe delete -f examples/model-agent/team.yaml   # the namespace, with the Secret
kubectl --context kind-boxe -n boxe-system delete configmap boxe-credprovider-k8s-namespace-policy
kubectl --context kind-boxe -n boxe-system rollout restart deployment/boxe-credprovider-k8s
```

## Where next

- [Sandboxes](guides/sandboxes.md) — `SandboxClass`es, security levels, and Docker in the Guest.
- [Egress](guides/egress.md) — routes, wildcards, Audit mode, and offline tests.
- [Credentials](guides/credentials.md) — AWS SigV4 roles, Sandbox Tokens, and custom providers.
- [Install](install.md) — deploy boxe on your own cluster.
