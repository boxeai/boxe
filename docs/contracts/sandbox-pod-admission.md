# Sandbox pod admission (P5.10)

What every Sandbox pod must be, and who refuses one that is not. The threat table's rows "Escape the sandbox", "Reach metadata, kubelet, Kubernetes API, other pods" and "Tamper with policy" ([architecture section 11](../architecture.md#11-threat-model), [threat matrix](../threat-matrix.md)) rest on these fields; before P5.10 they rested on trusted template authors ([findings/P5.1.md](../findings/P5.1.md), finding 1).

| | |
|---|---|
| Producer | The ValidatingAdmissionPolicy `boxe-sandbox-pod` and its binding, in kube-apiserver ([`deploy/boxe/boxe-sandbox-pod.yaml`](../../deploy/boxe/boxe-sandbox-pod.yaml)) |
| Parameter | ConfigMap `boxe-system/boxe-install`, key `sandboxRuntimeClasses` ([install settings](../install.md#1-the-namespace-and-the-install-settings), `internal/installsettings`) |
| Second layer | `boxe-node` (registration) and `boxe-identity` (Sandbox Certificates) check the RuntimeClass again, from the same key (`internal/sandboxpod`) |
| Tests | `internal/sandboxpod` (the policy in an envtest kube-apiserver, and every Sandbox template under `examples/`, `hack/`, `test/e2e/`), `TestSandboxPodAdmission` on kind, `TestThreatMatrix` red modes `kata` and `token` |

## Which pods

The policy applies to a pod on `CREATE`, and on `UPDATE` when the update makes it claim to be a Sandbox's pod, when it has any of these:

- an owner reference, controller or not, whose `apiVersion` is in group `agents.x-k8s.io` or `extensions.agents.x-k8s.io`;
- a label whose key starts with `agents.x-k8s.io/` (`sandbox-name-hash`, `claim-uid`, `warm-pool-sandbox`, and any later one);
- an annotation whose key starts with `agents.x-k8s.io/` (`claim-name`), or annotation `boxe.dev/creator`.

agent-sandbox creates every Sandbox's pod (Direct Sandbox, warm pool from a `SandboxTemplate`, adopted by a `SandboxClaim`) with a Sandbox controller owner reference and the `sandbox-name-hash` label, so all are covered. A pod created by hand with any of those markers, to pass for a Sandbox's pod, is held to the same rules. `boxe.dev/*` labels alone do not count: components and their clients carry them (`boxe.dev/credential-client` on `boxe-egress`), and without the Sandbox owner reference a pod is `NotSandbox` to [the binding](sandbox-binding.md), with no identity and no egress.

The fields checked cannot change on an existing pod, so an update of a pod that already claimed to be a Sandbox's is not checked; a pod admitted before the policy existed can still be updated (finalizers removed).

## Rules

Each refusal is `Forbidden` and names the policy, `ValidatingAdmissionPolicy 'boxe-sandbox-pod' with binding 'boxe-sandbox-pod' denied request: <message>`:

| Rule | Message |
|---|---|
| `spec.runtimeClassName` is set and is one of `sandboxRuntimeClasses` (split on `,`, compared exactly) | `a Sandbox pod must run under one of the install's sandboxRuntimeClasses [<value>] (ConfigMap boxe-system/boxe-install), not the node's default runtime (no runtimeClassName)` or `…, not RuntimeClass <name>` |
| `spec.automountServiceAccountToken` is `false` (unset is refused) | `a Sandbox pod must set automountServiceAccountToken: false (no Kubernetes credentials in the Guest)` |
| No volume has a projected `serviceAccountToken` source, mounted or not | `a Sandbox pod may not have a projected serviceAccountToken volume (no Kubernetes credentials in the Guest): <volumes>` |
| No volume has a projected `podCertificate` source ([architecture section 2](../architecture.md#2-components)) | `a Sandbox pod may not have a projected podCertificate volume (no private key in the Guest): <volumes>` |
| Every liveness, readiness and startup probe of every container and init container is `exec` | `a Sandbox pod may use exec probes only (the kubelet cannot connect into a Sandbox): <container> <probe> <httpGet\|tcpSocket\|grpc>, …` |
| Every `postStart` and `preStop` hook is `exec` or `sleep` | `a Sandbox pod's lifecycle hooks may be exec or sleep only (the kubelet cannot connect into a Sandbox): <container> <hook>, …` |
| `hostNetwork`, `hostPID` and `hostIPC` are false | `a Sandbox pod may not share the node's namespaces (boxe-node does not confine a host-network pod): <fields>` |
| No `hostPath` volume | `a Sandbox pod may not mount hostPath volumes (the node's files in the Guest): <volumes>` |

agent-sandbox (v1.0.12) reports the refusal on the Sandbox as condition `Ready=False`, reason `ReconcilerError`, with message `Error seen: pods "<name>" is forbidden: ValidatingAdmissionPolicy 'boxe-sandbox-pod' …`, and the Sandbox gets no pod.

Not checked, on purpose: `privileged` (granted inside the VM only, [section 9](../architecture.md#9-running-anything-in-the-guest)); `hostPort` (it opens a node port into the pod, which boxe-node's rules on the pod's interface still decide); ephemeral containers (they cannot have probes or hooks).

## The parameter

The binding reads `boxe-system/boxe-install` by name (`paramRef`, `parameterNotFoundAction: Deny`), the same object `boxe-node` and `boxe-identity` take `sandboxRuntimeClasses` from (as `$(BOXE_SANDBOX_RUNTIME_CLASSES)`, `TestInstallSettingsSourced`). There is no second copy of the set to drift. The value is one or more RuntimeClass names, comma-separated, no spaces, no repeats (`installsettings.ParseRuntimeClasses`; the components refuse to start on anything else).

- Key missing: the set is empty and every Sandbox pod is refused.
- ConfigMap missing: **every pod in the cluster is refused**, Sandbox or not (`failed to configure binding: no params found for policy binding with Deny parameterNotFoundAction`). The API server resolves the parameter before it evaluates the match conditions. That is the fail-closed choice (`DECISION(P5.10)`, [decisions/P5.10.md](../decisions/P5.10.md)): replace the ConfigMap in one command (`kubectl create --dry-run=client -f deploy/boxe/namespace.yaml -l app.kubernetes.io/part-of=boxe -o yaml | kubectl replace --force -f -`), and delete the binding before deleting the ConfigMap for good.

## The second layer

For a pod that admission did not police (the binding deleted or bypassed, or the pod admitted before the policy), the RuntimeClass is checked again:

- `boxe-node` does not register a `Claimed` or `Direct` Sandbox pod whose RuntimeClass is not in the set: no rules, no Tunnel, no DNS relay, no certificate request; the standing drop applies. It logs `Sandbox pod not registered: RuntimeClass not allowed` with `reason=runtime_class_not_allowed`, once per pod ([node listeners](node-listeners.md)).
- `boxe-identity` refuses `MintSandboxCertificate` for such a pod with `PERMISSION_DENIED`, `RUNTIME_CLASS_NOT_ALLOWED` (check 12 of the [identity service](identity-service.md#checks-in-order)).

The other rules (token, probes, host namespaces) have no second layer in boxe: the confinement rows already hold without them (a mounted token cannot reach the API server; the kubelet's probes are dropped), as `TestThreatMatrix`'s `token` red mode shows.
