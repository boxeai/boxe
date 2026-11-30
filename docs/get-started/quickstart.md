---
weight: 2
estimated_time: 30 minutes
description: Bring up boxe on a local kind cluster, create a Sandbox, and watch one request allowed and one denied from inside the Guest.
---

# Quickstart

This brings up boxe on a kind cluster inside a Lima VM, creates a Sandbox from a SandboxClass, and makes requests from inside the Guest: one the EgressPolicy allows, and some it denies.

> [!NOTE]
> The local setup targets macOS on Apple silicon. Kata needs `/dev/kvm`, so kind runs inside a Lima VM with nested virtualisation, and Sandboxes use the RuntimeClass `kata-qemu`. [Finding P0.2](../findings/P0.2.md) explains why.

## Prerequisites

- [Lima](https://lima-vm.io/) (`brew install lima`), [kind](https://kind.sigs.k8s.io/), `kubectl`, the Docker CLI and Go.
- About 8 CPUs, 28 GiB of memory and 100 GiB of disk for the VM. `BOXE_LIMA_CPUS`, `BOXE_LIMA_MEMORY` and `BOXE_LIMA_DISK` change them.

Run everything from a checkout of the repository.

## 1. Create the cluster

```shell
make cluster-up
eval "$(hack/env.sh)"
```

`make cluster-up` starts the Lima VM `boxe`, creates the kind cluster `boxe` on it, installs Kata on the sandbox nodes, and installs agent-sandbox. It is idempotent. `hack/env.sh` points `DOCKER_HOST` at the VM's Docker, which the image builds below need.

The kubectl context is `kind-boxe`. Pass it on every command:

```shell
kubectl --context kind-boxe get nodes
```

Sandbox nodes carry the label `boxe.dev/sandbox-node=true`, the taint of the same name, and the startup taint `boxe.dev/not-enforcing`, which `boxe-node` removes once it enforces. Until then no Sandbox is scheduled there.

## 2. Install boxe

```shell
make images            # build each component and load it into kind
make sandbox-base-image  # the Guest base image; also every Sandbox pod's trust init container
hack/public-roots.sh   # publish the public roots Guests trust
make deploy            # CRDs, then every component, into boxe-system
```

Wait for the components:

```shell
for d in ds/boxe-node deploy/boxe-egress deploy/boxe-identity deploy/boxe-controller deploy/boxe-ingress; do
  kubectl --context kind-boxe -n boxe-system rollout status $d --timeout=300s
done
```

Build `boxectl` for your own machine:

```shell
go build -o bin/boxectl ./cmd/boxectl
```

## 3. Check the policy offline

The quickstart's EgressPolicy, [`examples/quickstart/egress-policy.yaml`](../../examples/quickstart/egress-policy.yaml), lets every Sandbox of class `quickstart` (label `boxe.dev/class: quickstart`, which boxe sets from the class's name) make `GET` and `HEAD` requests to `example.com`, and passes `www.example.org` through without inspecting it:

```yaml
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

`boxectl` decides with the gateway's own code, with no cluster:

```shell
bin/boxectl explain -f examples/quickstart/egress-policy.yaml -n quickstart \
  -l boxe.dev/class=quickstart POST https://example.com/
```

```text
decision      deny
verdict       Deny
reason        NoMatchingRoute: the host is Inspected and no route of its rules allows the method and path
```

Its test file asserts the decisions this guide relies on:

```shell
bin/boxectl test examples/quickstart/egress-policy.tests.yaml
```

## 4. Create a Sandbox

Apply the Team namespace, the SandboxClass `quickstart` and the grant to use it ([`sandbox.yaml`](../../examples/quickstart/sandbox.yaml)), then the policy:

```shell
kubectl --context kind-boxe apply -f examples/quickstart/sandbox.yaml -f examples/quickstart/egress-policy.yaml
kubectl --context kind-boxe get sandboxclasses.boxe.samueltorres.github.io quickstart
```

A SandboxClass is a platform admin's object, cluster-scoped. It names the RuntimeClass (`kata-qemu`), the image (`curlimages/curl`) and the size; Kata sizes the VM from the memory limit. boxe renders the rest of the pod itself: no service account token, UID 1000 with no capabilities (the default security level, `NonRoot`), and the Egress Gateway's MITM root joined with the public roots at `/etc/boxe/trust/ca-bundle.pem`, which `CURL_CA_BUNDLE` and the other trust variables name, so `curl` trusts the intercepted leg with no flag. Every pod of the class gets the label `boxe.dev/class: quickstart`. The class shows `Accepted` `True` once `boxe-controller` has checked it. The Role and RoleBinding grant the verb `use` on the class in `quickstart`; without them nobody can make a Sandbox of it there.

Create a Sandbox of the class, as yourself. The arguments after `--` replace the image's command, so the Guest stays up:

```shell
bin/boxectl sandbox create demo --class quickstart -n quickstart --context kind-boxe -- sleep infinity
```

`create` waits until boxe has wired the Sandbox and prints its summary: its class, its identity, the policies that select it and whether each was accepted. `bin/boxectl sandbox get demo -n quickstart --context kind-boxe` prints it again, and `bin/boxectl sandbox classes -n quickstart --context kind-boxe` lists the classes you may use there.

## 5. Make requests from the Guest

An allowed request, intercepted by the gateway:

```shell
bin/boxectl sandbox exec demo -n quickstart --context kind-boxe -- \
  curl -sS -o /dev/null -w '%{http_code}\n' https://example.com/
```

`200`. The certificate the Guest saw was minted by the Egress Gateway for `example.com`.

A method the rule's routes do not allow:

```shell
bin/boxectl sandbox exec demo -n quickstart --context kind-boxe -- \
  curl -sS -X POST -o /dev/null -w '%{http_code}\n' https://example.com/
```

`403`. The gateway answered; the request never left the cluster.

A host no rule covers:

```shell
bin/boxectl sandbox exec demo -n quickstart --context kind-boxe -- \
  curl -sS -m 10 https://www.google.com/
```

It fails: the DNS relay answers `NXDOMAIN` for a name no rule covers, and a connection by IP address is closed at the gateway. Root in the Guest would change none of this. There is no route out of the VM except the Tunnel.

## 6. See the decisions

Every decision is a structured log line from the gateway, the DNS relay or ingress delivery:

```shell
kubectl --context kind-boxe -n boxe-system logs deploy/boxe-egress -c extproc --tail=20
```

The [decision event contract](../contracts/decision-event.md) describes each field and reason.

## Clean up

```shell
bin/boxectl sandbox delete demo -n quickstart --context kind-boxe
kubectl --context kind-boxe delete -f examples/quickstart/sandbox.yaml   # the namespace, the class and the grant
make cluster-down   # delete the kind cluster
make vm-down        # stop the Lima VM
```

## Next

- [Write an EgressPolicy](../guides/egress-policy.md): routes, credentials and tests.
- [`examples/classes`](../../examples/classes/): SandboxClasses for a small agent, Docker in the Guest (level `Privileged`) and a locked-down class, with their grants and policies.
- [Architecture](../architecture.md): what each component does and why.
