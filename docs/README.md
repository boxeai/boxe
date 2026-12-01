---
docsite: false
---

# boxe documentation

New to boxe? Read the [overview](overview.md), then run the [quickstart](quickstart.md).

## Get started

- [Overview](overview.md): what boxe is, the model, one request end to end, what it does not do.
- [Quickstart](quickstart.md): a local kind cluster, a first Sandbox, then a first agent calling a model API with a key it never sees.
- [Install](install.md): install boxe on a cluster that runs Kata Containers and agent-sandbox.

## Guides

- [Sandboxes](guides/sandboxes.md): write SandboxClasses, grant them to Teams, create Sandboxes, run Docker in the Guest.
- [Egress](guides/egress.md): write Egress Policies, roll them out in Audit mode, test them offline.
- [Credentials](guides/credentials.md): inject API keys and tokens, re-sign AWS requests, hand out Sandbox Tokens.
- [Ingress](guides/ingress.md): expose a Sandbox's ports to people, services and other Sandboxes.
- [Operations](guides/operations.md): decision events, metrics and alerts, rotation, upgrades, troubleshooting a denial.

## Reference

- API: [`Sandbox`](reference/sandbox.md), [`SandboxClass`](reference/sandboxclass.md), [`SandboxPool`](reference/sandboxpool.md), [`EgressPolicy`](reference/egresspolicy.md), [`IngressPolicy`](reference/ingresspolicy.md)
- [Credential Providers](reference/credential-providers.md): credential URIs, the `credentialProviders` setting and the namespace policy, the Kubernetes and AWS providers with their flags and refusals, AWS IAM setup, and the gRPC API for writing a provider.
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
- [Contracts](dev/contracts/README.md): the wire formats between components.
- [Roadmap](dev/roadmap.md): open work and open questions.
