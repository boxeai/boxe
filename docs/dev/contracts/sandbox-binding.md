---
title: Sandbox binding
weight: 2
description: How every boxe component maps a pod to its Sandbox, its identity, its selection labels and whether it has an identity at all.
---

# Sandbox binding

How any boxe component maps a Kubernetes pod to its Sandbox, the Sandbox's identity, the labels policies select on, and whether it has an identity at all. Written against agent-sandbox v1.0.12.

| Side | Who | What it does with this contract |
|---|---|---|
| Source | agent-sandbox controller | Creates and updates the objects below. On boxe's side only the boxe Sandbox reconciler in `boxe-controller` writes agent-sandbox objects |
| Consumer | `boxe-node` | Decides per pod on its node: register with identity, or leave to the standing drop |
| Consumer | `boxe-identity` | Decides whether to issue a Sandbox Certificate and what it names |
| Consumer | `boxe-egress` `ext_proc` | Checks a Sandbox Certificate against the live Sandbox on every CONNECT, and finds the labels to select policy |

All three must compute the same result from the same objects. The algorithm below is the whole definition: a pure function of one Pod and one Sandbox, implemented once in `internal/sandboxbinding` (`Compute`) and imported by every consumer.

## Objects read

| Object | API | Fields used |
|---|---|---|
| Pod | `v1` `Pod` | `metadata.namespace`, `.name`, `.uid`, `.labels`, `.annotations`, `.ownerReferences`, `.deletionTimestamp`; `spec.nodeName`; `status.phase`, `status.podIP` |
| Sandbox | `agents.x-k8s.io/v1beta1` `Sandbox` | `metadata.namespace`, `.name`, `.uid`, `.ownerReferences` |

`SandboxClaim` and `SandboxWarmPool` objects (`extensions.agents.x-k8s.io/v1beta1`) are not read: their names and UIDs come from the Sandbox's owner references. `SandboxTemplate` is not read. In this contract "Sandbox" is the agent-sandbox Sandbox. The agent-sandbox resources are named only in `internal/sandboxbinding` (`SandboxGVR`, `ClaimGVR`, `TemplateGVR`, `WarmPoolGVR`); every other package reaches them through it. `internal/sandboxrender` also names `SandboxTemplate` and `SandboxWarmPool`, which the reconciler renders for each boxe Sandbox; this contract reads neither.

The agent-sandbox keys this contract relies on:

| Key | On | Meaning |
|---|---|---|
| label `agents.x-k8s.io/claim-uid` | Pod | Present once a claim has adopted the Sandbox; value is the claim's UID |
| label `agents.x-k8s.io/warm-pool-sandbox` | Pod | Present while the Sandbox sits unclaimed in a warm pool; removed on adoption |
| annotation `agents.x-k8s.io/claim-name` | Pod | The adopting claim's name; set together with `claim-uid` |

## States

| State | Has identity | Meaning |
|---|---|---|
| `NotSandbox` | no | The pod is not a Sandbox's pod, or its Sandbox does not exist |
| `Unclaimed` | no | A warm-pool Sandbox nobody has claimed yet, or one whose adoption is half-way |
| `Claimed` | yes | Adopted by a `SandboxClaim`. Identity name is the claim's name |
| `Direct` | yes | A Sandbox created without a claim or a warm pool. Identity name is the Sandbox's name |
| `Ambiguous` | no | Owners, labels and annotations contradict each other |

Only `Claimed` and `Direct` have an identity.

## Algorithm

Input: a Pod, and the Sandbox with the Pod's namespace and the name its controller owner reference gives (absent if there is none).

1. **Owning Sandbox.** The Pod must have exactly one owner reference with `controller: true`, and it must have `kind: Sandbox`, an `apiVersion` in group `agents.x-k8s.io`, and `name` equal to the Pod's name. The Sandbox must exist, and its `metadata.uid` must equal that owner reference's `uid`. Otherwise: `NotSandbox`. Only agent-sandbox's controller may give a pod such an owner reference (the `boxe-sandbox-owner` admission policy, [Sandbox pod admission](sandbox-pod-admission.md#pods-rendered-from-a-sandboxclass)).
2. **Sandbox owners.** Collect the Sandbox's owner references (controller or not) of `kind: SandboxClaim` and of `kind: SandboxWarmPool`, both in group `extensions.agents.x-k8s.io`.
   - Exactly one `SandboxClaim` and no `SandboxWarmPool`: candidate `Claimed`, with claim name and UID from that reference. Go to step 3.
   - Exactly one `SandboxWarmPool` and no `SandboxClaim`: `Unclaimed`, unless the Pod carries `claim-uid` or `claim-name`, in which case `Ambiguous`.
   - Neither: candidate `Direct`. Go to step 4.
   - Anything else (both kinds, or two of one): `Ambiguous`.
3. **Claimed.** Let C be the claim from step 2.
   - Pod label `claim-uid` absent: `Unclaimed` (adoption in progress; the label follows).
   - `claim-uid` equals C's UID, annotation `claim-name` equals C's name, and label `warm-pool-sandbox` is absent: `Claimed`.
   - Anything else: `Ambiguous`.
4. **Direct.** If the Pod carries none of `claim-uid`, `claim-name` and `warm-pool-sandbox`: `Direct`. Otherwise `Ambiguous`.

Transitions converge: during adoption a pod passes `Unclaimed` → `Claimed`; any in-between combination is `Unclaimed` or `Ambiguous`, both of which have no identity. A component that sees `Ambiguous` re-evaluates on the next change to either object and never acts on the last good state.

## Result

For `Claimed` and `Direct`, the binding is:

| Field | Value |
|---|---|
| `namespace` | Pod's namespace (equal to the Sandbox's and the claim's) |
| `sandboxName`, `sandboxUID` | Sandbox's `metadata.name`, `metadata.uid`. `sandboxName` equals the pod's name |
| `podName`, `podUID` | Pod's `metadata.name`, `metadata.uid` |
| `claimName`, `claimUID` | From the Sandbox's claim owner reference. Empty for `Direct` |
| `identityName` | `claimName` for `Claimed`, `sandboxName` for `Direct` |
| `spiffeID` | `Claimed`: `spiffe://<trust-domain>/ns/<namespace>/sandbox/<claimName>`. `Direct`: `spiffe://<trust-domain>/ns/<namespace>/direct/<sandboxName>`. The two segments keep a claim and a directly created Sandbox of the same name apart. A re-created claim with the same name deliberately gets the same SPIFFE ID, so IAM trust and audit follow the name; the UIDs in the certificate keep the two instances apart inside boxe |

For every state, also:

| Field | Value |
|---|---|
| `selectionLabels` | The Pod's labels whose key has prefix exactly `boxe.dev/` (for example `boxe.dev/class`), except `boxe.dev/sandbox`. For `Claimed` and `Direct` only, plus `boxe.dev/sandbox: <identityName>` when `identityName` is at most 63 characters (a longer name gets no such label). Nothing else |
| `nodeName` | `spec.nodeName`, empty if unscheduled |
| `podIP` | `status.podIP`, IPv4 only; empty if unassigned |
| `active` | `deletionTimestamp` unset and `status.phase` is `Pending` or `Running` |

### Selection labels

Egress Policies select on `selectionLabels` only.

`boxe.dev/sandbox` selects exactly one Sandbox. Its value is the identity name, so for a boxe Sandbox it is the Sandbox's name. It is derived here, never read from the pod: a pod's own `boxe.dev/sandbox` is dropped, and the `boxe-sandbox-label` admission policy refuses it on a pod, a `SandboxTemplate`, an agent-sandbox Sandbox's pod template or a `SandboxClaim`'s `spec.additionalPodMetadata.labels` ([Sandbox pod admission](sandbox-pod-admission.md#pods-rendered-from-a-sandboxclass)). A pod made from another Sandbox's template therefore still carries its own claim's name. A pod with no identity has no `boxe.dev/sandbox`, and has no egress either.

The other labels come from the pod. For a boxe Sandbox the `boxe.dev/*` pod labels come from its `SandboxClass`, through the template `boxe-controller` renders: the class's `labels` plus `boxe.dev/class: <class name>`, which boxe sets and the `boxe-class-label` admission policy keeps boxe's ([Sandbox pod admission](sandbox-pod-admission.md#pods-rendered-from-a-sandboxclass)). A hand-written template's author sets them directly, but may not set `boxe.dev/class`. Claims can add pod labels only in agent-sandbox's allowlisted domain (`sandbox.users.io` by default) and are refused for anything else, so a claimer cannot choose a policy; whatever that allowlist is set to, `boxe-class-label` and `boxe-sandbox-label` refuse `boxe.dev/class` and `boxe.dev/sandbox` in a claim's `spec.additionalPodMetadata.labels` from everyone. Labels on the boxe Sandbox, the agent-sandbox Sandbox object and the claim are not used (the claim's name is, through `identityName`); a boxe Sandbox's spec has no field that reaches the pod's labels.

An EgressPolicy `sandboxSelector` that names any other key is accepted by the API server but never matches a Sandbox. An IngressPolicy selector that names one is refused by the CRD's validation.

### Identity across the Sandbox's life

- Claim adoption keeps the Sandbox name and UID and the pod UID, so a warm pod gains its identity in place.
- Suspend and resume keep the Sandbox name and UID but create a new pod with a new UID and IP, possibly on another node. The identity name and SPIFFE ID are unchanged; the old pod's certificate stops being accepted (its pod UID no longer matches) and the new pod gets a new one.
- Deleting and re-creating a claim of the same name gives the same SPIFFE ID but a new claim UID and Sandbox UID, so certificates of the old one are refused.
- The SPIFFE ID alone does not name one Sandbox for all time. Anything that must tell two Sandboxes apart uses `sandboxUID` (and `podUID` for the current instance).

## How each consumer uses it

| Consumer | Reads | Acts on |
|---|---|---|
| `boxe-node` | Pods with `spec.nodeName` = its node (field-selected watch), and their Sandboxes | `Claimed`/`Direct`, `active`, with an IPv4 address: register the interface with identity and request a certificate, subject to the checks in [the second layer](sandbox-pod-admission.md#the-second-layer) (RuntimeClass, system namespace, privileged runtime). `Unclaimed`, `NotSandbox` (outside the exempt namespaces), `Ambiguous`, or not `active`: register nothing, so the standing drop applies and the pod has no egress at all, not even DNS. A change of `podUID` behind an interface is a new registration |
| `boxe-identity` | One direct GET of the Pod and of the Sandbox per request, not a cache | See [identity service](identity-service.md) |
| `boxe-egress` | Watch caches of Pods and Sandboxes. Metadata-only watches are enough: the gateway takes `active` as "`deletionTimestamp` unset" and does not use `nodeName` or `podIP` | See [tunnel to gateway](tunnel-to-gateway.md): the certificate's identity must equal the binding computed from the live objects |

A component that cannot read the objects (API unreachable, cache not yet synced) has no binding for the pod and treats it as having no identity.
