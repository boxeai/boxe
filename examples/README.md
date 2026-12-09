# Examples

Ready-to-apply manifests for boxe. Every `EgressPolicy` and `IngressPolicy` here has a `<name>.tests.yaml` beside it; check them all offline, with no cluster:

```sh
go run ./cmd/boxectl test $(find examples -name '*.tests.yaml')
go run ./cmd/boxectl lint --fail-on warning -f examples/
```

`make policy-test` runs both. Each file's header comment says what it shows and the commands to apply it.

| Directory | What it shows | Walkthrough | How to try it |
|---|---|---|---|
| [`quickstart/`](quickstart/) | A Team namespace, a SandboxClass with curl and the grant to use it (`namespace.yaml`), a Sandbox (`sandbox.yaml`), and an EgressPolicy with one inspected and one passed-through host (`egress-policy.yaml`) | [Quickstart](../docs/quickstart.md) | `kubectl apply -f examples/quickstart/namespace.yaml -f examples/quickstart/egress-policy.yaml`, then `boxectl sandbox create demo --class quickstart -n quickstart -- sleep infinity` |
| [`model-agent/`](model-agent/) | A first agent that calls a model API: a Team and its Role (`team.yaml`), a class with a Placeholder key (`class.yaml`), the real key as a Secret and the admin's grant (`credential.yaml`), the EgressPolicy that injects the key (`egress-policy.yaml`), and a minimal harness (`harness.py`) | [Sandboxes](../docs/guides/sandboxes.md), [Credentials](../docs/guides/credentials.md) | Put your key in `credential.yaml`, then apply `team.yaml`, `class.yaml`, `credential.yaml` and `egress-policy.yaml`; `boxectl sandbox create agent-1 --class model-agent -n research` |
| [`sandbox-classes/`](sandbox-classes/) | SandboxClasses at each security level: `agent.yaml` (NonRoot), `custom-uid.yaml` (NonRoot with its own UID), `root.yaml` (Root plus a capability, locked images), `docker.yaml` (Privileged, Docker in the Guest); the grant to use them (`use-grant.yaml`); Sandboxes of them (`sandboxes.yaml`); and an EgressPolicy that selects by `boxe.dev/class` (`egress-policy.yaml`) | [Sandboxes](../docs/guides/sandboxes.md) | As a cluster admin, apply `use-grant.yaml` first (it creates namespace `agents`), then the classes and `egress-policy.yaml`, then `sandboxes.yaml` |
| [`egress-policies/`](egress-policies/) | One EgressPolicy per job: a model API, read-only GitHub, read-only git, package registries, Audit mode, one S3 bucket, an AWS role and static keys, a coding agent, an A2A caller, and the caller's half of sandbox-to-sandbox | [Egress](../docs/guides/egress.md), [Credentials](../docs/guides/credentials.md) | `boxectl test examples/egress-policies/<name>.tests.yaml`, then `kubectl apply -f` the policy |
| [`aws/`](aws/) | An IAM role per Team for AWS SigV4 re-signing: the IAM OIDC provider command (`oidc-provider.sh`), trust policies for a namespace and for one Sandbox (`trust-policy.json`, `trust-policy-one-sandbox.json`), a one-bucket permissions policy (`permissions-policy.json`), and a SandboxClass with Placeholder AWS keys (`class.yaml`) that [`s3-single-bucket.yaml`](egress-policies/s3-single-bucket.yaml) selects | [Credential Providers](../docs/reference/credential-providers.md#awsboxedev) | Run the AWS commands in `class.yaml`'s header, then `kubectl apply -f examples/aws/class.yaml -f examples/egress-policies/s3-single-bucket.yaml` |
| [`ingress-policies/`](ingress-policies/) | IngressPolicies: the creator, an OIDC group and a service by SPIFFE ID (`people-and-services.yaml`); the target's half of sandbox-to-sandbox (`sandbox-to-sandbox.yaml`) | [Ingress](../docs/guides/ingress.md) | `boxectl test examples/ingress-policies/<name>.tests.yaml`, then `kubectl apply -f` the policy and check its `Accepted` condition |
| [`sandbox-template/`](sandbox-template/) | A hand-written agent-sandbox SandboxTemplate (`sandbox-template.yaml`) with a warm pool and a direct claim (`claim.yaml`): the admin's escape hatch for what a class cannot express | [Sandboxes](../docs/guides/sandboxes.md) | `kubectl -n research apply -f examples/sandbox-template/sandbox-template.yaml -f examples/sandbox-template/claim.yaml` |
| [`install-values/`](install-values/) | Values of the boxe Helm chart for a cluster other than the local kind cluster: registry images, settings, platform nodes, OIDC for people | [Install](../docs/install.md) | Copy `values.yaml`, change the marked values, `helm upgrade --install boxe deploy/charts/boxe -n boxe-system -f <it>` |

The examples use placeholder values only. Replace them with your own; never commit a real credential.
