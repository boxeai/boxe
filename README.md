<p align="center"><img src="docs/assets/boxe-logo.svg" alt="boxe" width="420"></p>

# boxe

Run untrusted agent workloads in jailed Firecracker microVMs on Kubernetes, with sub-second snapshot restore, N-way fork, and in-place pause/resume.

Each Sandbox is a Firecracker microVM made from an admin-defined `SandboxClass` and scheduled through a zero-privilege Kubernetes Anchor Pod. The agent inside can have real root, run Docker or `kind`, and use any harness. Everything it sends out goes through a host-side fence and a shared Egress Gateway, which knows which Sandbox sent it, allows only the hosts, methods and paths an `EgressPolicy` names, and adds real credentials on the way out.

- **The Guest is never trusted.** Enforcement runs outside the VM: a per-VM host `netns`/`nftables` fence owned by `boxe-runner`, channel-bound mTLS with a node-authorizer check, and the gateway.
- **Egress is default-deny, DNS included.** A Sandbox with no matching `EgressPolicy` reaches nothing.
- **Real credentials never enter the VM.** The Guest holds Placeholders and zero Kubernetes tokens; the gateway injects real credentials from external Credential Providers.
- **Fast snapshots, forks, and pause.** `SandboxSnapshot` captures Full memory + XFS-reflinked disks for fast template resume and live N-way forks; `spec.paused` suspends vCPUs in place and closes egress immediately.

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

**Status:** pre-release. Tested end to end on a two-node `kubeadm` cluster (`boxe-fc-dev`) with Firecracker `v1.18.0`, `/dev/kvm`, and XFS `reflink=1`; bare-metal cloud EKS validation remains open ([roadmap](docs/dev/roadmap.md)).

## Documentation

| | |
|---|---|
| [Quickstart](docs/quickstart.md) | A Sandbox on a local kind cluster, with one request allowed and one denied |
| [Install](docs/install.md) | Deploy boxe on a Kubernetes cluster with the Helm chart |
| [Security](docs/security.md) | Threat model, guarantees and residual risks |
| [Architecture](docs/dev/architecture.md) | How boxe works inside |
| [Overview](docs/overview.md) · [Guides](docs/README.md#guides) · [Reference](docs/README.md#reference) | Concepts, tasks, and the `Sandbox`, `SandboxClass`, `SandboxSnapshot`, `EgressPolicy` and `boxectl` reference |
| [Examples](examples/README.md) | Classes and policies to copy; every policy has tests |

The docs are also a website: `hack/site.sh serve` builds and serves it locally ([site/README.md](site/README.md)).

## Developing

boxe develops on a two-node `kubeadm` Firecracker cluster (`boxe-fc-dev`); the [developer guide](docs/dev/README.md) has the details.

```sh
make check          # unit, envtest, chart, threat-mutations, lint, shellcheck, verify
make policy-test    # boxectl test and lint on examples/
```

## License

boxe is licensed under the [Apache License 2.0](LICENSE). Some parts are forked from [Agent Substrate](https://github.com/agent-substrate/substrate) and [ate-gress](https://github.com/ate-tooling/ate-gress); [NOTICE](NOTICE) lists them.
