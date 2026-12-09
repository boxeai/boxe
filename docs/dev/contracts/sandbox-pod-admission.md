---
title: Sandbox pod admission
weight: 15
description: What every Sandbox pod must be, which admission policies refuse one that is not, and the checks boxe-node and boxe-identity repeat.
---

# Sandbox pod admission

What every Sandbox pod must be, and who refuses one that is not. The guarantees "the Guest cannot escape the sandbox", "the Guest cannot reach metadata, the kubelet, the Kubernetes API or other pods" and "the Guest cannot tamper with policy" ([security](../../security.md)) rest on these fields, so they are enforced at admission rather than trusted to template authors.

| | |
|---|---|
| Producer | The ValidatingAdmissionPolicy `boxe-sandbox-pod` and its binding, in kube-apiserver ([`deploy/charts/boxe/templates/boxe-sandbox-pod.yaml`](../../../deploy/charts/boxe/templates/boxe-sandbox-pod.yaml)) |
| Parameter | ConfigMap `boxe-system/boxe-install`, key `sandboxRuntimeClasses` ([install settings](../../reference/install-settings.md), `internal/installsettings`) |
| Second layer | `boxe-node` (registration) and `boxe-identity` (Sandbox Certificates) check the RuntimeClass again, from the same key (`internal/sandboxpod`). `boxe-node` also checks a privileged pod's runtime |
| Tests | `internal/sandboxpod` (the policy in an envtest kube-apiserver, every Sandbox template under `examples/`, `hack/`, `test/e2e/`, and the pod `boxe-controller` renders for each `SandboxClass` there), `TestSandboxPodAdmission` on kind (its dry runs of a Sandbox's pod are made as agent-sandbox's controller), `TestThreatMatrix` red modes `kata` and `token` |

## Which pods

The policy never applies to a pod in `kube-system` or `boxe-system` (the policy's `namespaceSelector` on `kubernetes.io/metadata.name`, which the API server sets and nobody can change). Elsewhere it applies to a pod on `CREATE`, and on `UPDATE` when the update makes it claim to be a Sandbox's pod, when it has any of these:

- an owner reference, controller or not, whose `apiVersion` is in group `agents.x-k8s.io` or `extensions.agents.x-k8s.io`;
- a label whose key starts with `agents.x-k8s.io/` (`sandbox-name-hash`, `claim-uid`, `warm-pool-sandbox`, and any other);
- an annotation whose key starts with `agents.x-k8s.io/` (`claim-name`), or annotation `boxe.dev/creator`.

agent-sandbox creates every Sandbox's pod (Direct Sandbox, warm pool from a `SandboxTemplate`, adopted by a `SandboxClaim`, and a boxe Sandbox's, from the template `boxe-controller` renders) with a Sandbox controller owner reference and the `sandbox-name-hash` label, so all are covered. A pod created by hand with any of those markers, to pass for a Sandbox's pod, is held to the same rules; one with a Sandbox owner reference is refused outright unless agent-sandbox's controller creates it (`boxe-sandbox-owner`, below). `boxe.dev/*` labels alone do not count: components and their clients carry them (`boxe.dev/credential-client` on `boxe-egress`), and without the Sandbox owner reference a pod is `NotSandbox` to [the binding](sandbox-binding.md), with no identity and no egress.

The fields checked cannot change on an existing pod, so an update of a pod that already claimed to be a Sandbox's is not checked; a pod admitted while the policy was absent can still be updated (finalizers removed).

## Rules

Each refusal is `Forbidden` and names the policy, `ValidatingAdmissionPolicy 'boxe-sandbox-pod' with binding 'boxe-sandbox-pod' denied request: <message>`:

| Rule | Message |
|---|---|
| `spec.runtimeClassName` is set and is one of `sandboxRuntimeClasses` (split on `,`, compared exactly) | `a Sandbox pod must run under one of the install's sandboxRuntimeClasses [<value>] (ConfigMap boxe-system/boxe-install), not the node's default runtime (no runtimeClassName)` or `…, not RuntimeClass <name>` |
| `spec.automountServiceAccountToken` is `false` (unset is refused) | `a Sandbox pod must set automountServiceAccountToken: false (no Kubernetes credentials in the Guest)` |
| No volume has a projected `serviceAccountToken` source, mounted or not | `a Sandbox pod may not have a projected serviceAccountToken volume (no Kubernetes credentials in the Guest): <volumes>` |
| No volume has a projected `podCertificate` source ([component certificate](component-certificate.md)) | `a Sandbox pod may not have a projected podCertificate volume (no private key in the Guest): <volumes>` |
| Every liveness, readiness and startup probe of every container and init container is `exec` | `a Sandbox pod may use exec probes only (the kubelet cannot connect into a Sandbox): <container> <probe> <httpGet\|tcpSocket\|grpc>, …` |
| Every `postStart` and `preStop` hook is `exec` or `sleep` | `a Sandbox pod's lifecycle hooks may be exec or sleep only (the kubelet cannot connect into a Sandbox): <container> <hook>, …` |
| `hostNetwork`, `hostPID` and `hostIPC` are false | `a Sandbox pod may not share the node's namespaces (boxe-node does not confine a host-network pod): <fields>` |
| No `hostPath` volume | `a Sandbox pod may not mount hostPath volumes (the node's files in the Guest): <volumes>` |

agent-sandbox (v1.0.12) reports the refusal on the agent-sandbox Sandbox as condition `Ready=False`, reason `ReconcilerError`, with message `Error seen: pods "<name>" is forbidden: ValidatingAdmissionPolicy 'boxe-sandbox-pod' …`, and the Sandbox gets no pod.

Not checked, on purpose: `privileged` (granted inside the VM only; `boxe-node` checks the runtime instead, below); `hostPort` (it opens a node port into the pod, which `boxe-node`'s rules on the pod's interface still decide); ephemeral containers (they cannot have probes or hooks).

## The parameter

The binding reads `boxe-system/boxe-install` by name (`paramRef`, `parameterNotFoundAction: Deny`), the same object `boxe-node` and `boxe-identity` take `sandboxRuntimeClasses` from (as `$(BOXE_SANDBOX_RUNTIME_CLASSES)`, `TestInstallSettingsSourced`). There is no second copy of the set to drift. The value is one or more RuntimeClass names, comma-separated, no spaces, no repeats (`installsettings.ParseRuntimeClasses`; the components refuse to start on anything else).

- Key missing: the set is empty and every Sandbox pod is refused.
- ConfigMap missing: **every pod outside `kube-system` and `boxe-system` is refused**, Sandbox or not (`failed to configure binding: no params found for policy binding with Deny parameterNotFoundAction`). The API server resolves the parameter before it evaluates the match conditions, but after the `namespaceSelector`, which is why the system namespaces are left out by selector. This is the fail-closed choice: replace the ConfigMap by deleting it and upgrading the release at once ([Operations](../../guides/operations.md#upgrades-and-the-crd-skew-guard)), and delete the binding before deleting the ConfigMap for good.

## The second layer

For a pod that admission did not police (the binding deleted or bypassed, or the pod admitted while the policy was absent), the RuntimeClass is checked again:

- `boxe-node` does not register a `Claimed` or `Direct` Sandbox pod whose RuntimeClass is not in the set: no rules, no Tunnel, no DNS relay, no certificate request; the standing drop applies. It logs `Sandbox pod not registered: RuntimeClass not allowed` with `reason=runtime_class_not_allowed`, once per pod ([node listeners](node-listeners.md#registration)).
- `boxe-identity` refuses `MintSandboxCertificate` for such a pod with `PERMISSION_DENIED`, `RUNTIME_CLASS_NOT_ALLOWED` (check 12 of the [identity service](identity-service.md#checks-in-order)).

No Sandbox runs in `kube-system` or `boxe-system`, which the policy does not police. `boxe-node` does not register a `Claimed` or `Direct` Sandbox pod there, whatever its fields, and logs `Sandbox pod not registered: in a system namespace` with `reason=system_namespace`, once per pod. `boxe-identity` refuses it with `PERMISSION_DENIED`, `SANDBOX_IN_SYSTEM_NAMESPACE` (check 13). A Sandbox lands there only if someone with write access to those namespaces, a cluster admin, creates an agent-sandbox Sandbox, SandboxClaim or boxe Sandbox there, or a pod that names one as its owner; it then gets no rules, no Tunnel and no certificate.

A privileged Sandbox pod (any container, init or ephemeral one with `privileged: true`) is a confined Guest only while the Kata runtime sets `privileged_without_host_devices = true`. `boxe-node` does not register a `Claimed` or `Direct` Sandbox pod that is privileged unless the CRI runtime's verbose status reports `containerd.runtimes.<handler>.privileged_without_host_devices = true` for the handler of the pod's RuntimeClass (`internal/runtimecheck`, cached for a minute). Any other answer (a runtime that does not report it, an unknown handler, `false`, an error) leaves it unregistered, logged `Sandbox pod not registered: privileged, and its runtime is not known to set privileged_without_host_devices` with `reason=privileged_host_devices`, once per pod. `boxe-identity` does not repeat this check.

The other rules (token, probes, host namespaces) have no second layer in boxe: the confinement guarantees already hold without them (a mounted token cannot reach the API server; the kubelet's probes are dropped), as `TestThreatMatrix`'s `token` red mode shows.

## Pods rendered from a SandboxClass

`boxe-controller` renders the pod of every boxe Sandbox from the Sandbox and its `SandboxClass` (`internal/sandboxrender`). The renderer sets every rule above by construction: the class's RuntimeClass, which must be one of `sandboxRuntimeClasses`; `automountServiceAccountToken: false` and no token or pod-certificate volume; exec-only probes (the class's `readyCommand`); no host namespaces and no hostPath. It also sets no pod annotations, boxe's node selector and toleration, and no wildcard or `boxe.dev/not-enforcing` toleration. The container ports it declares are the Sandbox's own `spec.ports`. No security level reaches a rule this policy checks. The policy does not trust the renderer and checks its output like any other pod, so a renderer bug is refused here.

Six more policies, in [`deploy/charts/boxe/templates/boxe-sandbox-class.yaml`](../../../deploy/charts/boxe/templates/boxe-sandbox-class.yaml), guard the class path, the selection labels and the Sandbox owner reference. None takes a parameter, so none spares a namespace.

| Policy | Matches | Rule |
|---|---|---|
| `boxe-sandbox-class-use` | CREATE of a boxe `Sandbox` or a `SandboxPool` | The requesting user may `use` `sandboxclasses`, resource name `spec.className`, in the object's namespace, asked of the authorizer with live groups. Refused with `you may not use SandboxClass <class> in namespace <ns>: …` |
| `boxe-backend-claim` | CREATE and UPDATE of `SandboxClaim` | A claim whose `spec.warmPoolRef.name` starts with `boxe-` (a warm pool `boxe-controller` rendered for a boxe Sandbox or a SandboxPool) only by `boxe-controller`. An update that leaves `warmPoolRef` as it was is not checked |
| `boxe-backend-warm-pool` | CREATE and UPDATE of `SandboxWarmPool` | A warm pool whose `spec.sandboxTemplateRef.name` starts with `boxe-` (a template `boxe-controller` rendered for a boxe Sandbox or a SandboxPool) only by `boxe-controller`. Refused with `SandboxTemplate <name> is rendered by boxe-controller for a boxe Sandbox or SandboxPool: only boxe-controller may write a warm pool naming it; …`. An update that leaves `sandboxTemplateRef` as it was is not checked |
| `boxe-class-label` | CREATE and UPDATE of `SandboxTemplate`, `SandboxClaim`, agent-sandbox `Sandbox` and pods | Adding or changing label `boxe.dev/class` (on the pod template, a claim's `spec.additionalPodMetadata.labels`, or a pod's own labels) only by `boxe-controller` on a `SandboxTemplate`, only by agent-sandbox's controller on an agent-sandbox Sandbox or a pod, and by nobody on a `SandboxClaim`: agent-sandbox copies a claim's pod labels onto the claimed Sandbox and pod, so a claim on a warm pool of an unlabelled template would otherwise put its pod in any class. `boxe-controller`'s claims carry only the creator annotation there. An update that leaves it as it was is not checked |
| `boxe-sandbox-label` | CREATE and UPDATE of `SandboxTemplate`, `SandboxClaim`, agent-sandbox `Sandbox` and pods | Nobody adds or changes label `boxe.dev/sandbox` (on the pod template, a claim's `spec.additionalPodMetadata.labels`, or a pod's own labels), not even `boxe-controller` or agent-sandbox's controller: the [binding](sandbox-binding.md#selection-labels) derives it. An update that leaves it as it was is not checked |
| `boxe-sandbox-owner` | CREATE and UPDATE of pods | An owner reference whose `apiVersion` is in group `agents.x-k8s.io`, controller or not, only by agent-sandbox's controller, at create or added by update (one whose `apiVersion`, `kind`, `name` and `uid` were not all there before). Refused with `only the agent-sandbox controller may give a pod an owner reference to Sandbox <name>: …`. Such a pod would [bind](sandbox-binding.md) as that Sandbox. An update that adds none is not checked |

All six are `failurePolicy: Fail`, and nobody else is exempt, cluster admins included. `TestSandboxClassUse`, `TestClassLabelGuard`, `TestSandboxLabelGuard`, `TestSandboxPoolAdmission`, `TestBackendWarmPoolGuard` and `TestSandboxOwnerGuard` (`internal/sandboxreconcile`) run them in an envtest kube-apiserver; the first shows that a namespaced RoleBinding satisfies the `use` check. On kind, `TestSandboxPool/warm-pool-on-rendered-template-refused`, `TestSandboxLabel/template-reuse` and `TestSandboxPodAdmission/refused-pod-owned-by-a-podless-sandbox` show the last two refusing.

## Fence admission policies

Four more policies, in [`deploy/charts/boxe/templates/boxe-fence.yaml`](../../../deploy/charts/boxe/templates/boxe-fence.yaml), guard the per-namespace NetworkPolicy fence (`boxe-fence`) maintained by `boxe-controller`. All four are `failurePolicy: Fail` and take no parameter.

| Policy | Kind | Matches | Rule |
|---|---|---|---|
| `boxe-fence-pod-stamp` | Mutating | `CREATE` of pods outside `kube-system` and `boxe-system` matching the Sandbox-pod condition when `boxe.dev/fenced` is absent | Stamps `boxe.dev/fenced: "true"` on the pod |
| `boxe-fence-pod-label` | Validating | `CREATE` and `UPDATE` of pods | On `CREATE` of any Sandbox pod: requires `boxe.dev/fenced: "true"` on the pod and `boxe.dev/fenced: "true"` on the namespace (`namespaceObject`). On `UPDATE` of any pod: refuses adding, changing or removing `boxe.dev/fenced`, and refuses turning a running unfenced pod into a Sandbox pod |
| `boxe-fence-netpol-writers` | Validating | `CREATE`, `UPDATE` and `DELETE` of `networkpolicies.networking.k8s.io`, `ciliumnetworkpolicies.cilium.io` and `ciliumlocalredirectpolicies.cilium.io` | In namespaces carrying `boxe.dev/fenced: "true"` or `boxe.dev/team: "true"`, allows only `boxe-controller` (and `kube-system:namespace-controller` deleting resources in a terminating namespace) |
| `boxe-fence-namespace-label` | Validating | `CREATE` and `UPDATE` of `namespaces` | Allows only `boxe-controller` to set, change or remove `boxe.dev/fenced` on a Namespace |

`TestFenceAdmission` (`internal/fence`) runs all four in an envtest kube-apiserver; `TestFenceThreatMatrix` proves them end to end on kind with `boxe-node`'s rule set off.
