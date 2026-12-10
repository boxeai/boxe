---
docsite: false
---

# boxe documentation

New to boxe? Read the [overview](overview.md), then run the [quickstart](quickstart.md).

## Get started

- [Overview](overview.md): what boxe is, the model, one request end to end, what it does not do.
- [Quickstart](quickstart.md): a local kind cluster, a first Sandbox, then a first agent calling a model API with a key it never sees.
- [Install](install.md): install boxe on a Kubernetes cluster with Firecracker sandbox nodes.

## Guides

- [Sandboxes](guides/sandboxes.md): write SandboxClasses, grant `use` in namespaces, create Sandboxes, run Docker in the Guest.
- [Egress](guides/egress.md): write Egress Policies, roll them out in Audit mode, test them offline.
- [Credentials](guides/credentials.md): inject secrets into headers, mint Sandbox Tokens, re-sign AWS SigV4 requests, or add a Credential Provider.
- [Operations](guides/operations.md): decision events, metrics and alerts, rotation, upgrades, troubleshooting a denial.

## Reference

- API: [`Sandbox`](reference/sandbox.md), [`SandboxClass`](reference/sandboxclass.md), [`SandboxSnapshot`](reference/sandboxsnapshot.md), [`EgressPolicy`](reference/egresspolicy.md)
- [Credential Providers](reference/credential-providers.md): credential URIs, `credentialProviders` registration, bundled providers (`k8s.boxe.ai`, `aws.boxe.ai`), namespace policy, and the gRPC API.
- [`boxectl`](reference/boxectl.md): every command, flag and lint code, and the test-file format.
- [Install settings](reference/install-settings.md): the `boxe-install` keys, and the labels, annotations and taints boxe uses.
- [Decision events](reference/decision-events.md): what each decision records, every reason and status code.
- [Security](security.md): the threat model, what boxe guarantees, how each guarantee is tested, and the residual risks.
- [Glossary](../GLOSSARY.md)
- [Examples](../examples/README.md)

## Developing boxe

- [Developer guide](dev/README.md): repository layout, the local environment, tests and gates, working rules.
- [Architecture](dev/architecture.md): how each component works inside.
- [Design decisions](dev/design-decisions.md): the choices that shape boxe, and why.
- [Roadmap](dev/roadmap.md): open work and open questions.
