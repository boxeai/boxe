<p align="center"><img src="docs/assets/boxe-logo.svg" alt="boxe" width="420"></p>

# boxe

Run untrusted agent workloads in microVMs on Kubernetes.

Each Sandbox is a Kata microVM. The agent inside can have real root, run Docker and use any harness. Everything it sends out goes through a shared gateway, which checks which Sandbox sent it and allows only the hosts, methods and paths that the Sandbox's policy names. The gateway adds real credentials on the way out, so they never enter the VM.

```yaml
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: EgressPolicy
metadata: {name: model-api, namespace: research}
spec:
  sandboxSelector:
    matchLabels: {boxe.dev/class: model-agent}
  rules:
  - https:
      hosts: [api.anthropic.com]
      routes:
      - methods: [POST]
        paths: [/v1/messages]
      effects:
        replaceHeaders:
        - header: x-api-key
          credentialUri: boxe-secret://k8s.boxe.dev/research/anthropic/api-key
```

**Status:** pre-release. It is built and tested end to end on a local kind cluster. EKS is the production target and is not tested yet.

## Documentation

| | |
|---|---|
| [Overview](docs/overview.md) | What boxe is and how one request leaves a Sandbox |
| [Quickstart](docs/quickstart.md) | A Sandbox on a local kind cluster, with one request allowed and one denied |
| [Guides](docs/README.md#guides) | Sandboxes, egress, credentials, ingress, operations |
| [API reference](docs/README.md#reference) | `Sandbox`, `SandboxClass`, `EgressPolicy`, `IngressPolicy`, `boxectl` |
| [Examples](examples/README.md) | Ready-made classes and policies; every policy has tests that `boxectl test` runs |
| [Developing boxe](docs/dev/README.md) | Environment, internals, design decisions, roadmap |

The docs are also published as a website, which `hack/site.sh serve` builds and serves locally ([site/README.md](site/README.md)).

Some parts are forked from [Agent Substrate](https://github.com/agent-substrate/substrate); [NOTICE](NOTICE) lists them.
