# Examples

Manifests to copy and adapt. Every `EgressPolicy` has an offline `<name>.tests.yaml` beside it, and values like API keys or AWS account IDs are placeholders (never commit a real credential).

## Walkthroughs

| Directory | What it shows | Guide |
|---|---|---|
| [`quickstart/`](quickstart/) | Sandbox namespace, `curl` `SandboxClass`, RBAC `use` grant, `Sandbox`, and inspected + passthrough `EgressPolicy` | [Quickstart](../docs/quickstart.md) |
| [`model-agent/`](model-agent/) | End-to-end model agent: namespace RBAC, Placeholder-key `SandboxClass`, Secret + grant, `EgressPolicy`, and stdlib Python harness | [Quickstart](../docs/quickstart.md#part-2-your-first-agent), [Credentials](../docs/guides/credentials.md) |
| [`aws/`](aws/) | Self-contained AWS S3 SigV4 setup: IAM OIDC provider script, trust/permissions policies, Placeholder-env `SandboxClass`, and single-bucket `EgressPolicy` | [Credentials](../docs/guides/credentials.md), [Credential Providers](../docs/reference/credential-providers.md#awsboxedev) |

## Recipes

| Directory | What it shows | Guide |
|---|---|---|
| [`sandbox-classes/`](sandbox-classes/) | `SandboxClass`es for each security level (`NonRoot`, custom UID/GID, `Root`, `Privileged` for Docker), full namespace RBAC, and `Sandbox` manifests | [Sandboxes](../docs/guides/sandboxes.md) |
| [`egress-policies/`](egress-policies/) | Tested `EgressPolicy` recipes: `coding-agent`, `model-apis` (Anthropic/OpenAI/Gemini), `github-readonly`, `git-readonly`, `package-registries`, `aws-sigv4`, `internal-oidc-api` (`sandboxJwt`), and `audit-rollout` | [Egress](../docs/guides/egress.md), [Credentials](../docs/guides/credentials.md) |
| [`install/`](install/) | Production Helm values overrides, Flux `OCIRepository` + `HelmRelease`, and Argo CD `Application` | [Install](../docs/install.md) |

## Try them

```sh
# Quickstart: apply, then create a Sandbox.
kubectl apply -f examples/quickstart/namespace.yaml -f examples/quickstart/egress-policy.yaml
boxectl sandbox create demo --class quickstart -n quickstart -- sleep infinity

# Model agent: replace REPLACE-ME-with-your-anthropic-api-key in credential.yaml first.
kubectl apply -f examples/model-agent/namespace.yaml -f examples/model-agent/class.yaml \
  -f examples/model-agent/credential.yaml -f examples/model-agent/egress-policy.yaml
boxectl sandbox create agent-1 --class model-agent -n research
```

## Test the policies

Run every policy test and lint check offline with no cluster (`make policy-test` runs both):

```sh
go run ./cmd/boxectl test $(find examples -name '*.tests.yaml' | sort)
go run ./cmd/boxectl lint --fail-on warning -f examples/
```
