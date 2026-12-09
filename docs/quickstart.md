---
title: Quickstart
weight: 2
estimated_time: 30 minutes
description: Bring up boxe on a local kind cluster, create a Sandbox, see one request allowed and one denied from inside the Guest, then run your first agent.
---

# Quickstart

You will bring up boxe on a kind cluster inside a Lima VM, create a Sandbox, and make requests from inside its Guest: one the `EgressPolicy` allows and one it denies. Then, in [part 2](#part-2-your-first-agent), an agent harness calls a model API with a key the Guest never sees.

Run every command from the root of a checkout of this repository.

## Before you start

- macOS on Apple silicon. Kata needs `/dev/kvm`, so kind runs inside a Lima VM with nested virtualisation, and Sandboxes use the RuntimeClass `kata-qemu`.
- [Lima](https://lima-vm.io/), [kind](https://kind.sigs.k8s.io/), `kubectl`, the Docker CLI and Go.
- About 6 CPUs, 18 GiB of memory and 100 GiB of disk for the VM. `BOXE_LIMA_CPUS`, `BOXE_LIMA_MEMORY` and `BOXE_LIMA_DISK` change them.

## Part 1: your first Sandbox

### 1. Create the cluster

```shell
make cluster-up
eval "$(hack/env.sh)"
```

`make cluster-up` starts the Lima VM `boxe`, creates the kind cluster `boxe` in it with Cilium as the CNI, installs Kata on the sandbox nodes, agent-sandbox and cert-manager, and turns on the API server's audit log. Running it again is safe. `hack/env.sh` points `DOCKER_HOST` at the VM's Docker, which the image builds need.

The kubectl context is `kind-boxe`. Pass it on every command:

```shell
kubectl --context kind-boxe get nodes
```

### 2. Install boxe

```shell
make images              # build every component and push it to the VM's local registry
make sandbox-base-image  # the Guest base image
hack/public-roots.sh     # publish the public CA roots that Guests trust
make deploy              # the boxe Helm chart, CRDs first
```

Wait for the components, and build `boxectl` for your own machine:

```shell
for d in ds/boxe-node deploy/boxe-podcert deploy/boxe-identity deploy/boxe-controller \
         deploy/boxe-egress deploy/boxe-ingress deploy/boxe-credprovider-k8s deploy/boxe-credprovider-aws; do
  kubectl --context kind-boxe -n boxe-system rollout status $d --timeout=300s
done
go build -o bin/boxectl ./cmd/boxectl && export PATH="$PWD/bin:$PATH"
```

### 3. Check the policy offline

[`examples/quickstart/egress-policy.yaml`](../examples/quickstart/egress-policy.yaml) lets every Sandbox of class `quickstart` send `GET` and `HEAD` to `example.com`, and passes TLS to `www.example.org` through uninspected:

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

`boxectl` decides with the Egress Gateway's own code, with no cluster:

```shell
boxectl explain -f examples/quickstart/egress-policy.yaml -n quickstart \
  -l boxe.dev/class=quickstart POST https://example.com/
```

```text
decision      deny
verdict       Deny
reason        NoMatchingRoute: the host is Inspected and no route of its rules allows the method and path
```

The policy's test file holds every decision this guide relies on:

```shell
boxectl test examples/quickstart/egress-policy.tests.yaml
```

### 4. Create a Sandbox

[`examples/quickstart/namespace.yaml`](../examples/quickstart/namespace.yaml) holds the Team namespace `quickstart` (labelled `boxe.dev/team: "true"`, which `boxe-controller` fences with NetworkPolicy `boxe-fence` and marks `boxe.dev/fenced: "true"`), the SandboxClass `quickstart` (Kata, the `curlimages/curl` image, 512Mi of memory) and the RBAC grant of the verb `use` on that class in `quickstart`. Apply it and the policy:

```shell
kubectl --context kind-boxe apply -f examples/quickstart/namespace.yaml -f examples/quickstart/egress-policy.yaml
kubectl --context kind-boxe get sandboxclasses.boxe.boxeai.github.io quickstart
```

The class shows `Accepted` `True` once `boxe-controller` has checked it. boxe gives every Sandbox of the class the label `boxe.dev/class: quickstart`, which the policy selects, and a trust bundle with the Egress Gateway's root in it, so `curl` in the Guest trusts the gateway with no flag.

Create a Sandbox of the class. The arguments after `--` replace the image's command, so the Guest stays up:

```shell
boxectl sandbox create demo --class quickstart -n quickstart --context kind-boxe -- sleep infinity
```

`create` waits until the Sandbox is ready, then prints its class, its SPIFFE ID and the policies that select it. The first start pulls the image and boots a VM, which can take a minute or two. [`examples/quickstart/sandbox.yaml`](../examples/quickstart/sandbox.yaml) is the same Sandbox as YAML, if you prefer `kubectl apply`.

### 5. One allowed request, one denied

An allowed request, from inside the Guest:

```shell
boxectl sandbox exec demo -n quickstart --context kind-boxe -- \
  curl -sS -o /dev/null -w '%{http_code}\n' https://example.com/
```

```text
200
```

The Egress Gateway terminated TLS, matched `GET /` against the rule's routes and sent the request on.

A method the routes do not allow:

```shell
boxectl sandbox exec demo -n quickstart --context kind-boxe -- \
  curl -sS -X POST -o /dev/null -w '%{http_code} %header{boxe-deny-reason}\n' https://example.com/
```

```text
403 route_not_matched
```

The gateway answered; the request never left the cluster. A host no rule covers fails earlier, at DNS:

```shell
boxectl sandbox exec demo -n quickstart --context kind-boxe -- curl -sS -m 10 https://www.google.com/
```

```text
curl: (6) Could not resolve host: www.google.com
```

Root in the Guest would change none of this: every packet leaves the VM through the node, and the node sends it only to the Tunnel or the DNS relay.

### 6. Read the decision event for the deny

Every decision is one JSON log line with `"msg":"boxe.decision"`, written by the gateway replica that made it. Read every `boxe-egress` replica:

```shell
for p in $(kubectl --context kind-boxe -n boxe-system get pods -l app.kubernetes.io/name=boxe-egress -o name); do
  kubectl --context kind-boxe -n boxe-system logs "$p" -c extproc --since=10m
done | grep '"boxe.decision"' | grep '/ns/quickstart/sandbox/demo"' | grep '"reason":"route_not_matched"'
```

The event has `"stage":"request"`, `"decision":"deny"`, `"reason":"route_not_matched"`, the Sandbox's SPIFFE ID, the policy (`quickstart/quickstart`) and rule that covered the host, and the method and path. The [decision event reference](reference/decision-events.md) describes every field and reason. The `www.google.com` lookup is in the `boxe-node` pods' logs, with `"stage":"dns"` and `"reason":"name_not_covered"`.

### 7. Clean up

```shell
boxectl sandbox delete demo -n quickstart --context kind-boxe
kubectl --context kind-boxe delete -f examples/quickstart/egress-policy.yaml -f examples/quickstart/namespace.yaml
```

Keep the cluster for part 2. When you are done with it:

```shell
make cluster-down   # delete the kind cluster
make vm-down        # stop the Lima VM
```

## Part 2: your first agent

An agent harness calls Anthropic's Messages API. The Guest holds only a Placeholder key; the Egress Gateway puts the real key in on the one route the policy allows. You need an Anthropic API key in `$ANTHROPIC_API_KEY` on your workstation. It goes into a Kubernetes Secret, never into the Sandbox.

The files are in [`examples/model-agent/`](../examples/model-agent/). Steps 1 to 3 are a platform admin's; steps 4 to 6 are what any member of the Team does.

### 1. The Team and the class

```shell
kubectl --context kind-boxe apply -f examples/model-agent/team.yaml -f examples/model-agent/class.yaml
```

`team.yaml` creates the namespace `research` and a Role with what a member needs for `boxectl sandbox`. `class.yaml` is the SandboxClass `model-agent` on the boxe base image, with `ANTHROPIC_API_KEY=placeholder-not-a-key` in its environment, and the grant of `use` on it in `research`.

### 2. The key and the grant

[`credential.yaml`](../examples/model-agent/credential.yaml) is a Secret `research/anthropic`, and the Kubernetes provider's namespace policy, which lets `research`'s Sandboxes read the Secrets in `research`. Put your key in as you apply it, so it is never written to a file. The provider reads the policy at start, so restart it after applying:

```shell
sed "s/REPLACE-ME-with-your-anthropic-api-key/$ANTHROPIC_API_KEY/" examples/model-agent/credential.yaml \
  | kubectl --context kind-boxe apply -f -
kubectl --context kind-boxe -n boxe-system rollout restart deployment/boxe-credprovider-k8s
kubectl --context kind-boxe -n boxe-system rollout status deployment/boxe-credprovider-k8s --timeout=300s
```

A Secret is served only if an admin has granted its namespace. Nothing is granted by default, not even a Team's own namespace.

### 3. The policy

[`examples/model-agent/egress-policy.yaml`](../examples/model-agent/egress-policy.yaml) lets Sandboxes of class `model-agent` send `POST /v1/messages` and `POST /v1/messages/count_tokens` to `api.anthropic.com`, with `x-api-key` replaced by the key named `boxe-secret://k8s.boxe.dev/research/anthropic/api-key`. Everything else is denied, including other paths on the same host.

```shell
boxectl test examples/model-agent/egress-policy.tests.yaml
boxectl lint --fail-on warning -f examples/model-agent/egress-policy.yaml
kubectl --context kind-boxe apply -f examples/model-agent/egress-policy.yaml
kubectl --context kind-boxe -n research get egresspolicy model-agent
```

The policy shows `Accepted` `True` within a few seconds.

### 4. Create the Sandbox and look inside

```shell
boxectl sandbox create agent-1 --class model-agent -n research --context kind-boxe
boxectl sandbox shell agent-1 -n research --context kind-boxe
```

In the Guest's shell:

```shell
echo "$ANTHROPIC_API_KEY"
# placeholder-not-a-key

curl -s -o /dev/null -w '%{http_code} %header{boxe-deny-reason}\n' \
  -H "x-api-key: $ANTHROPIC_API_KEY" https://api.anthropic.com/v1/models
# 403 route_not_matched: the host is allowed, this path is not

exit
```

### 5. Run the harness

[`harness.py`](../examples/model-agent/harness.py) sends one message to the Messages API with the key from its environment, as it would anywhere else. Copy it into the Guest and run it:

```shell
boxectl sandbox exec agent-1 -n research --context kind-boxe -- \
  sh -c 'printf "%s" "$1" > /tmp/harness.py' - "$(cat examples/model-agent/harness.py)"
boxectl sandbox exec agent-1 -n research --context kind-boxe -- \
  python3 /tmp/harness.py "Say hello in five words."
```

The reply is the model's. The request left the Guest with the Placeholder; the Egress Gateway matched it against `model-agent`, replaced `x-api-key` with the key from the Secret and sent it to `api.anthropic.com` itself.

> [!NOTE]
> Pass scripts as arguments, as above, not through `exec -i` and a pipe: with non-TTY stdin, an exec into a Kata pod loses all output after the first command once stdin ends. Interactive `shell` sessions are not affected.

### 6. See that the key never entered the Guest

The allowed request's decision event names the credential by its URI and says it was injected:

```shell
for p in $(kubectl --context kind-boxe -n boxe-system get pods -l app.kubernetes.io/name=boxe-egress -o name); do
  kubectl --context kind-boxe -n boxe-system logs "$p" -c extproc --since=10m
done | grep '"boxe.decision"' | grep '/ns/research/sandbox/agent-1"' | grep '"reason":"rule_matched"'
```

It has `"policy":{"namespace":"research","name":"model-agent"}` and `"credential":{"type":"replaceHeaders","headers":{"x-api-key":{"credential_uri":"boxe-secret://k8s.boxe.dev/research/anthropic/api-key","provider":"k8s.boxe.dev","injected":true}},"injected":true}`: the reference, never the value. Inside the Guest the variable is still the Placeholder: the key was added after the request left the VM, and the response the Guest got back does not carry it.

### 7. Clean up

```shell
boxectl sandbox delete agent-1 -n research --context kind-boxe
kubectl --context kind-boxe delete -f examples/model-agent/egress-policy.yaml -f examples/model-agent/class.yaml
kubectl --context kind-boxe delete -f examples/model-agent/team.yaml   # the namespace, with the Secret
kubectl --context kind-boxe -n boxe-system delete configmap boxe-credprovider-k8s-namespace-policy
kubectl --context kind-boxe -n boxe-system rollout restart deployment/boxe-credprovider-k8s
```

## Where next

- [Sandboxes](guides/sandboxes.md): write your own SandboxClasses and grant them to Teams.
- [Egress](guides/egress.md): routes, wildcards, Audit mode and testing policies offline.
- [Credentials](guides/credentials.md): other providers, AWS roles and Sandbox Tokens.
- [Install](install.md): install boxe on a cluster of your own.
