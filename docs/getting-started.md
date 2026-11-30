# Getting started

By the end of this guide an agent harness in a Sandbox calls a model API through an Egress Policy. The Guest holds only a Placeholder key: the Egress Gateway puts the real key in, on the one route the policy allows, and nothing else leaves the VM.

You need:

- boxe installed ([install guide](install.md)), with `hack/public-roots.sh` run and the base image available (`make sandbox-base-image` on kind).
- `kubectl` pointed at the cluster, and a checkout of this repository (the commands run from its root).
- An Anthropic API key in `$ANTHROPIC_API_KEY` on your workstation. It goes into a Kubernetes Secret, never into the Sandbox.
- Go, to build `boxectl`:

  ```sh
  go build -o bin/boxectl ./cmd/boxectl && export PATH="$PWD/bin:$PATH"
  ```

Steps 1 to 4 are for a platform admin or team lead: they set up a Team and say what its Sandboxes may reach. Steps 5 to 8 are what any member of the Team does with their own kubeconfig.

## 1. A Team namespace

A Team is a namespace; policies and Secrets belong to it. [`examples/getting-started/team.yaml`](../examples/getting-started/team.yaml) creates namespace `research` and a Role `sandbox-user` with what `boxectl sandbox` needs (boxe Sandboxes, read access to pods, events and policies, and `pods/exec`; no rights on SandboxClaims, which `boxe-controller` makes), and nothing that would let a member choose labels or read Secrets. Which SandboxClasses the namespace may use is a separate grant, in step 4:

```sh
kubectl apply -f examples/getting-started/team.yaml
kubectl -n research create rolebinding sandbox-user-alice --role=sandbox-user --user=alice@example.com
```

Use each member's username as the API server knows it (`kubectl auth whoami` prints yours).

## 2. The real key, as a Secret

```sh
kubectl -n research create secret generic anthropic --from-literal=api-key="$ANTHROPIC_API_KEY"
kubectl -n research label secret anthropic boxe.dev/credential=true
```

Only Secrets with the label `boxe.dev/credential: "true"`, in a namespace an admin granted to the Sandbox's (D91), can be injected (decision D11): being allowed to write a policy does not make any Secret injectable.

The policy names the key by URI, `boxe-secret://k8s.boxe.dev/research/anthropic/api-key` (D90), and the Kubernetes Credential Provider serves it only to Sandboxes of a namespace an admin has granted `research`. Nothing is granted by default, not even a Team's own namespace (D91). As a cluster admin, grant it once:

```sh
kubectl -n boxe-system create configmap boxe-credprovider-k8s-grants 2>/dev/null || true
kubectl -n boxe-system patch configmap boxe-credprovider-k8s-grants --type merge -p '{"data":{"research":"[research]"}}'
```

The provider applies it at once, without a restart. Without it, the request in step 6 gets `403 credential_refused` and the decision event names `NAMESPACE_NOT_GRANTED`. [The operator guide](operator-guide.md#granting-a-namespace) has the format.

## 3. The Egress Policy

[`examples/policies/model-api.yaml`](../examples/policies/model-api.yaml) lets Sandboxes labelled `boxe.dev/profile: model-agent` send `POST /v1/messages` and `POST /v1/messages/count_tokens` to `api.anthropic.com`, with the `x-api-key` header replaced by the Secret's value. Everything else is denied, including other paths on the same host. Check it offline first; `boxectl` decides with the gateway's own code:

```sh
boxectl test examples/policies/model-api.tests.yaml
boxectl lint -f examples/policies/model-api.yaml
kubectl apply -f examples/policies/model-api.yaml
kubectl -n research get egresspolicy model-api
```

The last command shows `Accepted` `True` within a few seconds (boxe-controller writes it). The [policy cookbook](policy-cookbook.md) has more policies like this one.

## 4. A SandboxClass, and the grant to use it

Policies select Sandboxes by labels, and the labels come from the Sandbox's SandboxClass, never from the person creating it. A class is cluster-scoped and only a platform admin writes it; boxe renders the pod from it (Kata, no service account token, the trust bundle for the gateway's TLS interception and the variables that name it). [`examples/getting-started/model-agent.yaml`](../examples/getting-started/model-agent.yaml) is a SandboxClass `model-agent` on the boxe base image, with label `boxe.dev/profile: model-agent` (which `model-api` selects) and `ANTHROPIC_API_KEY=placeholder-not-a-key` in the environment. Its security level is the default, `NonRoot`: the Guest's processes run as UID 1000 with no capabilities. The file also grants the verb `use` on the class in `research` (D113); without it nobody can make a Sandbox of it there:

```sh
kubectl apply -f examples/getting-started/model-agent.yaml
kubectl get sandboxclasses.boxe.samueltorres.github.io model-agent
```

The class shows `Accepted` `True` within a few seconds (`boxe-controller` writes it). A class whose RuntimeClass is not one of the install's `sandboxRuntimeClasses`, or that is otherwise invalid, shows `False` with the reason, and makes no Sandbox.

## 5. Create a Sandbox

From here on, as a Team member:

```sh
boxectl sandbox classes -n research
boxectl sandbox create agent-1 --class model-agent -n research
```

`classes` lists the classes you may use in `research`, with the policies each would get. `create` writes a boxe Sandbox (`sandboxes.boxe.samueltorres.github.io`) of class `model-agent` as you (its creator stamp names you); `boxe-controller` renders the class into the Sandbox's pod and makes its SandboxClaim, and `create` waits until boxe has wired the Sandbox: bound to a VM and its Sandbox Certificate issued. Then it prints the Sandbox's SPIFFE ID (`spiffe://<trust-domain>/ns/research/sandbox/agent-1`), the policies that select it with their `Accepted` condition, and any warnings. The Sandbox starts cold: the first start pulls the image and boots a VM, which can take a minute or two; later ones take a few seconds. `create` has no flag for labels, ports, security or policies: those come from the class. It may choose an image, env, a size and the command, inside the class's bounds ([`boxectl`](boxectl.md#sandbox)).

```sh
boxectl sandbox get agent-1 -n research
```

prints the same summary again. A warning there (no Egress Policy selects the Sandbox, a policy is not `Accepted`, the certificate is not issued yet) means the next steps will not work.

## 6. Look around inside

```sh
boxectl sandbox shell agent-1 -n research
```

opens a shell in the Guest. Inside, as UID 1000 in a microVM (the class's level is `NonRoot`):

```sh
echo "$ANTHROPIC_API_KEY"
# placeholder-not-a-key: the Guest never has the real key

curl -s -o /dev/null -w '%{http_code} %header{boxe-deny-reason}\n' -H "x-api-key: $ANTHROPIC_API_KEY" https://api.anthropic.com/v1/models
# 403 route_not_matched: the host is allowed, this route is not

curl -sS https://example.com/ || true
# curl: (6) Could not resolve host: example.com: no rule covers the name, so the DNS relay answers NXDOMAIN

exit
```

## 7. Run the harness

[`examples/getting-started/harness.py`](../examples/getting-started/harness.py) is a minimal harness: it sends one message to the Messages API with the key from its environment, exactly as it would outside boxe. Copy it into the Guest and run it:

```sh
boxectl sandbox exec agent-1 -n research -- sh -c 'printf "%s" "$1" > /tmp/harness.py' - "$(cat examples/getting-started/harness.py)"
boxectl sandbox shell agent-1 -n research
```

and in the shell:

```sh
python3 /tmp/harness.py "Say hello in five words."
exit
```

The reply is the model's. The request left the Guest with the Placeholder; the Egress Gateway matched it against `model-api`, replaced `x-api-key` with the key from the Secret, and sent it to `api.anthropic.com` itself. `MODEL` in the environment picks another model (default `claude-opus-5-5`).

The harness is copied with its text as an argument, not with `exec -i` and a pipe: with non-TTY stdin, an exec into a Kata pod loses all output after the first command once stdin ends (`kubectl exec -i` behaves the same; interactive shells do not, docs/findings/P5.5.md). Prefer `shell` for interactive work and `exec <name> -- <command>` without `-i` for one-off commands.

## 8. See the decision, and clean up

Every decision is one structured log line (`"msg":"boxe.decision"`) at the gateway that made it. A platform admin can read the harness's request:

```sh
for p in $(kubectl -n boxe-system get pods -l app.kubernetes.io/name=boxe-egress -o name); do
  kubectl -n boxe-system logs "$p" -c extproc --since=10m
done | grep '"boxe.decision"' | grep '/ns/research/sandbox/agent-1"' | grep '"stage":"request"'
```

The allowed request has `"reason":"rule_matched"`, `"policy":{"namespace":"research","name":"model-api"}`, `"credential":{"type":"replaceHeaders","headers":{"x-api-key":{"credential_uri":"boxe-secret://k8s.boxe.dev/research/anthropic/api-key","provider":"k8s.boxe.dev","injected":true}},"injected":true}`: the key's URI, never its value. The `/v1/models` request from step 6 is there too, with `"reason":"route_not_matched"`. [The operator guide](operator-guide.md#decision-events) explains the fields.

Delete the Sandbox when you are done:

```sh
boxectl sandbox delete agent-1 -n research
```

Its claim and its backend objects go with it; nothing of `agent-1` is reused. To remove everything from this guide: `kubectl delete -f examples/getting-started/model-agent.yaml -f examples/policies/model-api.yaml`, then `kubectl delete -f examples/getting-started/team.yaml` (which deletes the namespace and the Secret), and remove the grant: `kubectl -n boxe-system patch configmap boxe-credprovider-k8s-grants --type merge -p '{"data":{"research":null}}'`.

## Where next

- [Policy cookbook](policy-cookbook.md): GitHub read-only, Git, package registries, one S3 bucket, Sandbox to Sandbox.
- [`boxectl`](boxectl.md): testing, explaining and linting policies offline.
- [Operator guide](operator-guide.md): key rotation, decision events and metrics, upgrades.
