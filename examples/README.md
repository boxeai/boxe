# Examples

Manifests to copy. Each file's header comment says what it shows and the commands to apply it. The values are placeholders: replace them with your own, and never commit a real credential.

| Directory | What it shows | Walkthrough |
|---|---|---|
| [`quickstart/`](quickstart/) | A sandbox namespace with a SandboxClass and the grant to use it, a Sandbox, and an EgressPolicy with one inspected and one passed-through host | [Quickstart](../docs/quickstart.md) |
| [`model-agent/`](model-agent/) | A first agent calling a model API: namespace and Role, a class with a Placeholder key, the real key and the admin's grant, the EgressPolicy that injects it, and a minimal harness | [Sandboxes](../docs/guides/sandboxes.md), [Credentials](../docs/guides/credentials.md) |
| [`sandbox-classes/`](sandbox-classes/) | One SandboxClass per security level (NonRoot, NonRoot with its own UID, Root, Privileged for Docker), the `use` grant, Sandboxes of them, and an EgressPolicy that selects by `boxe.dev/class` | [Sandboxes](../docs/guides/sandboxes.md) |
| [`egress-policies/`](egress-policies/) | One EgressPolicy per job: a model API, read-only GitHub and git, package registries, Audit mode, one S3 bucket, an AWS role and static keys, a coding agent | [Egress](../docs/guides/egress.md), [Credentials](../docs/guides/credentials.md) |
| [`aws/`](aws/) | The AWS side of SigV4 re-signing: the IAM OIDC provider, trust and permissions policies, and a class with Placeholder AWS keys for [`s3-single-bucket.yaml`](egress-policies/s3-single-bucket.yaml) | [Credential Providers](../docs/reference/credential-providers.md#awsboxedev) |
| [`install-values/`](install-values/) | Helm values for a cluster other than the local kind cluster | [Install](../docs/install.md) |
| [`gitops/`](gitops/) | Installing and upgrading the released chart with a Flux `HelmRelease` (CRDs `CreateReplace`) or an Argo CD `Application` (server-side apply) | [Install](../docs/install.md) |

## Try them

```sh
# Quickstart: apply, then create a Sandbox.
kubectl apply -f examples/quickstart/namespace.yaml -f examples/quickstart/egress-policy.yaml
boxectl sandbox create demo --class quickstart -n quickstart -- sleep infinity

# Model agent: put your key in credential.yaml first.
kubectl apply -f examples/model-agent/namespace.yaml -f examples/model-agent/class.yaml \
  -f examples/model-agent/credential.yaml -f examples/model-agent/egress-policy.yaml
boxectl sandbox create agent-1 --class model-agent -n research
```

## Test the policies

Every `EgressPolicy` here has a `<name>.tests.yaml` beside it. Check them all offline, with no cluster (`make policy-test` runs both):

```sh
go run ./cmd/boxectl test $(find examples -name '*.tests.yaml')
go run ./cmd/boxectl lint --fail-on warning -f examples/
```
