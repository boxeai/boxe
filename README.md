<p align="center"><img src="docs/assets/boxe-logo.svg" alt="boxe" width="420"></p>

# boxe

Run untrusted agent workloads in Kata microVMs on Kubernetes.

Each Sandbox is a microVM made from an admin-defined `SandboxClass`. The agent inside can have real root, run Docker and use any harness. Everything it sends out goes through a shared Egress Gateway, which knows which Sandbox sent it, allows only the hosts, methods and paths an `EgressPolicy` names, and adds real credentials on the way out.

- **The Guest is never trusted.** Enforcement runs outside the VM: a Cilium NetworkPolicy at the pod boundary and the gateway.
- **Egress is default-deny, DNS included.** A Sandbox with no matching `EgressPolicy` reaches nothing.
- **Real credentials never enter the VM.** The Guest holds Placeholders; the gateway injects real credentials from external Credential Providers.

```yaml
apiVersion: boxe.ai/v1alpha1
kind: EgressPolicy
metadata: {name: model-api, namespace: research}
spec:
  sandboxSelector:
    matchLabels: {boxe.ai/class: model-agent}
  rules:
  - https:
      hosts: [api.anthropic.com]
      routes:
      - methods: [POST]
        paths: [/v1/messages]
      effects:
        replaceHeaders:
        - header: x-api-key
          credentialUri: boxe-secret://k8s.boxe.ai/research/anthropic/api-key
```

**Status:** pre-release. Tested end to end on a local kind cluster with Kata; EKS is the production target and is not tested yet.

## Documentation

| | |
|---|---|
| [Quickstart](docs/quickstart.md) | A Sandbox on a local kind cluster, with one request allowed and one denied |
| [Install](docs/install.md) | Deploy boxe on a Kubernetes cluster with the Helm chart |
| [Security](docs/security.md) | Threat model, guarantees and residual risks |
| [Architecture](docs/dev/architecture.md) | How boxe works inside |
| [Overview](docs/overview.md) · [Guides](docs/README.md#guides) · [Reference](docs/README.md#reference) | Concepts, tasks, and the `Sandbox`, `SandboxClass`, `EgressPolicy` and `boxectl` reference |
| [Examples](examples/README.md) | Classes and policies to copy; every policy has tests |

The docs are also a website: `hack/site.sh serve` builds and serves it locally ([site/README.md](site/README.md)).

## Developing

boxe develops on kind with Kata inside a Lima VM; the [developer guide](docs/dev/README.md) has the details.

```sh
make test          # unit, envtest, chart and example-policy tests
make policy-test   # boxectl test and lint on examples/
make cluster-up    # Lima VM with kind, Kata and agent-sandbox
make gate          # build, push, deploy and run the end-to-end suites
```

## License

boxe is licensed under the [Apache License 2.0](LICENSE). Some parts are forked from [Agent Substrate](https://github.com/agent-substrate/substrate) and [ate-gress](https://github.com/ate-tooling/ate-gress); [NOTICE](NOTICE) lists them.
