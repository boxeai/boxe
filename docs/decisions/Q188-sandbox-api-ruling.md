# Q188–Q194 ruling: the shape of the boxe Sandbox API (D112–D123)

Status: **Q188–Q194 answered by the user on 2026-11-30; the rest decided by a Fable decider the same day and awaiting the user's review. Not built.** The user's answers: Q188 accepted, and the class must also carry an admin-chosen security level (D123). Q189 accepted. Q190 accepted, with `image.allowed: ["*"]` meaning any image and absence meaning the default image only. Q191–Q194 accepted. The decider's own additions (D113, the extra class fields in D114, D120, D121) are still open to review. The user asked for a high-level Sandbox abstraction in place of the free-text `spec.template`, with some configurability "but not too much", resembling OpenShell and Agent Substrate. The lead drafted Q188–Q194. This file compares the two projects, rules on each question and on the backend, and proposes the spec.

Substrate was read from the local clone at `/Users/samuel/src/github.com/agent-substrate/substrate` (paths below are relative to it). OpenShell was taken from the research notes of 2026-11-27 (a shallow clone of https://github.com/NVIDIA/OpenShell); the decider did not re-read that repo. Nothing in the ruling rests on an OpenShell fact the notes mark unverified.

## Ruling in one paragraph

The lead's draft stands, with six changes. An admin-owned, cluster-scoped, fully typed `SandboxClass` replaces the template (D112). A namespace may use a class only where RBAC grants the verb `use` (D113). The class also carries `ports` and `readyCommand`, which today's templates need, and `image.allowed: ["*"]` allows any image (D114). The class has a typed `security` section with three levels, `NonRoot`, `Root` and `Privileged`, and the rules that protect the node stay fixed (D123). A Sandbox names a class and may set image, command, args, env and resources inside the class's bounds; its env only adds names (D115). boxe keeps `SandboxClaim` as the backend and the identity anchor, and `boxe-controller` generates the template behind it (D120). Class-made Sandboxes start cold in the first package; warm pools return as a small namespaced `SandboxPool` kind (D121).

## 1. OpenShell and Substrate, side by side

| Dimension | OpenShell | Agent Substrate | What boxe takes |
|---|---|---|---|
| What a caller sets to create one | `CreateSandboxRequest`: name, labels, annotations, `workload_template` (a name) or an inline `spec` with image, env, command, resources, `policy`, `providers`, `restart_policy`, `service_exposures`. `--template` conflicts with the inline flags. (`proto/openshell.proto`, `crates/openshell-cli/src/main.rs`) | `Actor`: name, atespace, `actor_template` (required reference, same atespace), an optional `worker_selector` that only narrows the template's, and `source_tag`. Nothing else. (`api/ateapi/v1/ateapi.proto`, message `Actor`, line 538) | Substrate's small object, plus OpenShell's few per-Sandbox overrides, each bounded by the class. |
| Template or class | Two: the inline template, and a workspace-scoped `SandboxWorkloadTemplate` (image, env, cpu, memory, gpu, `driver_config`, start-up service level). | `ActorTemplate`, atespace-scoped and typed: containers, volumes, resources, snapshot config. No pod spec anywhere. Not a CRD (`examples/hello-actor/actor-template.yaml` in `ate-tooling/agent-substrate-operator`). Infrastructure is a separate admin object, the `WorkerPool` CRD: worker image, node selector, tolerations, `sandboxClasses` (`gvisor`, `microvm`). (`api/infra/k8s/ate/v1/workerpool_types.go`) | One typed kind. Substrate shows a typed template with no pod spec is enough. Its split of admin infrastructure from workload is kept inside one admin-owned class. |
| Images | Any OCI image. The operator sets a default. No allowlist was found. | Required per container and pinned by digest, because snapshots depend on it. (`Container.image`, line 1326) | A class default plus an allowlist, where `["*"]` gives OpenShell's "any image". Digest pinning is not required: boxe has no snapshots. |
| Command and env | `command[]` and `environment` on the spec. No Secret or ConfigMap references. | `command`, `args`, `env` on the template's container. Literal values only, no `$(VAR)` expansion. (`EnvVar`, line 1434) | Both agree: literal env only. boxe does the same. |
| Resources | `--cpu`, `--memory`, `--gpu` per sandbox. The operator has a `resource_admission` setting. | On the template, required, limits only: `cpu_millicores`, `memory_bytes`. The microVM boots at that size. (`ResourceRequirements`, line 1220) | Class default and max; a Sandbox may choose within them. |
| Raw escape hatch | `driver_config`, typed per driver, off by default (`allow_driver_config`). | None. | None in boxe's API. |
| Guest privileges | Fixed: `runAsNonRoot`, all capabilities dropped, no privilege escalation, seccomp `RuntimeDefault`. | Per container: `security_context.capabilities` with `add` from an allowlist of twelve and `drop`. No privileged mode. (`Capabilities`, line 1411) | A level chosen by the admin on the class (D123). boxe can offer more than either, because the boundary is the VM. |
| Node-side posture | Fixed by the Kubernetes driver: no host namespaces, no service account token, its own volumes and init container. (`crates/openshell-driver-kubernetes/src/driver.rs`) | Fixed by the worker and the `SandboxConfig` an admin installs. | Fixed by `boxe-controller`'s renderer, and still enforced at pod admission (P5.10). |
| Lifetime | No TTL field. `--no-keep` deletes on exit. Stop and start exist. | No TTL field (none in `ateapi.proto`). Suspend, resume and revert are verbs. | No lifetime field (D107 stands). |
| Policy | Inline in the create request, chosen by the caller. Hot-updated later. | A separate singleton child resource of the Actor, `EgressPolicy` named `default`, with its own RPCs and authorization. Default deny. (line 588) | Substrate's side: policy is never a Sandbox field. boxe's selecting `EgressPolicy` and the `boxe.dev/sandbox` label (D102) give the per-Sandbox case. |
| Credentials | Providers attached to the sandbox by name. Placeholders in the workload. | Named by URI inside a policy rule (`CredentialHeader.credential_uri`, line 825). Providers decide access. | Substrate's, as ADR 0006 already did. |
| Update | Only when stopped: image, command, env. | `actor_template` is mutable and takes effect at the next resume. | Immutable. boxe has no stop or resume in its API. |
| Status | `phase` (11 values), conditions, policy version, exit code, endpoints. | `state` (7 values), worker assignment, crash, snapshots. (`ActorStatus`, line 891) | Unchanged from D111. |
| Kubernetes backend | An agent-sandbox `Sandbox` written directly, pod inline. No template CRD, no claim. | Its own scheduler and workers. | Not OpenShell's here. See D120. |
| Roadmap | Issue #6073: CRDs with `templateRef`, `providers`, `stopped`. | n/a | Confirms the direction: a Sandbox that names a reusable object. |

What the two agree on, and boxe copies: the workload is described by typed fields, not a pod; env is literal; credentials reach the workload only as placeholders; posture is not the caller's to set. Where they differ, boxe follows Substrate on policy (separate object) and OpenShell on convenience (image, env, command and size per sandbox).

## 2. Rulings

### D112 (Q188): a cluster-scoped, admin-only `SandboxClass`

**Ruling.** Accepted by the user, who added the security level (D123). Kind `SandboxClass`, cluster-scoped, shortName `boxclass`, category `boxe`. Only platform admins write it. Its name is a DNS label of at most 63 characters, because it becomes a label value.

**Why.**
- What a class fixes is cluster business: RuntimeClass, node placement, which registries, how large. Kubernetes already models that as a cluster-scoped `*Class`.
- One step for a platform. It creates a Sandbox and names a class. Substrate needs an `ActorTemplate` first only because of golden snapshots, which boxe does not have.
- It completes D99. Admins no longer write agent-sandbox templates for the normal path.

**Rejected.**
- **A namespaced `SandboxTemplate` of boxe's own** (Substrate's and OpenShell's scope). It lets a Team choose RuntimeClass and placement, or needs a second admin kind above it. Three levels is too much.
- **Class plus namespaced template.** The same three levels.
- **Keep `spec.template` beside the class.** Two ways to make a Sandbox, and the one the user dislikes stays.

### D113 (new): a class is usable only where RBAC grants `use`

**Ruling.** Creating a Sandbox with `className: x` in namespace `n` needs the verb `use` on `sandboxclasses`, resource name `x`, checked in namespace `n`. A ValidatingAdmissionPolicy on boxe `Sandbox` CREATE does the check with CEL's `authorizer`, as the requesting user, with live groups. A Role and RoleBinding in the Team's namespace can grant it, the way PodSecurityPolicy's `use` worked. No grant means no Sandbox.

**Why.**
- A cluster-scoped class is otherwise open to every namespace. Classes differ in image allowlist, size and placement.
- A selector field on the class ("which namespaces") would match everything when absent, which ADR 0008 forbids. RBAC has no such default.
- It runs at admission, so there are no stale groups (the problem D105 avoided), and no webhook.
- The spec is immutable (D116), so the create-time check is the only one needed.

**Rejected.**
- **Open to all namespaces.** Simpler. Tolerable under "Team members are trusted", but not fail-closed.
- **A required `namespaces` list on the class.** Meets the rule, but every new Team means an edit to every class.
- **A SubjectAccessReview by `boxe-controller`.** Needs stamped groups (D105).

**To prove before it counts.** An envtest that a namespaced RoleBinding satisfies `authorizer.group(...).resource('sandboxclasses').namespace(n).name(x).check('use')`. If it does not, fall back to ClusterRoleBindings, and return the question to the user.

### D114 (Q189): the class holds typed fields only

**Ruling.** Accepted by the user. Fields: `runtimeClassName`, `image.default`, `image.allowed`, `resources.default`, `resources.max`, `security` (D123), `labels`, `ports`, `env`, `disk`, `readyCommand`, `placement`. No pod template, no driver config. The spec is in section 3.

**Images (the user's decision on Q190).**
- `image.allowed` absent: only `image.default` runs.
- `image.allowed: ["*"]`: any image. `"*"` must be the only entry.
- Otherwise each entry is an exact repository, or a prefix that ends in `/`. A bare prefix `ghcr.io/acme` would also match `ghcr.io/acme-evil`.
- The shipped example classes use `["*"]`. A class is locked down only on purpose, and its example says so.
- **Why not "absent means any".** An older CRD prunes fields it does not know (D25, D80–D82). A pruned allowlist would then turn a locked class into an open one, silently.
- **The trade-off, for the user.** Writing `allowed: ["*"]` costs one line per class, once, and no image ever needs allow-listing after that. In return, a class that loses the field for any reason falls back to its default image instead of opening to every image.

**Decider's additions to the draft, for review.**
- **`ports`.** Ingress delivers only to TCP ports the pod declares (D26). Without a field, no class-made Sandbox could ever be reached. *Amended by the user on 2026-11-30 (Q216): ports moved to the Sandbox's `spec.ports`; see [P8.4.md](P8.4.md).*
- **`readyCommand`.** The base image's `boxe-guest-ready` exec probe exists today. Exec is the only probe kind P5.10 allows, so the field cannot express a forbidden one.
- **`placement.nodeSelector` only narrows.** boxe always sets `boxe.dev/sandbox-node: "true"` and its toleration. A class cannot remove or override them.
- **`boxe.dev/class: <name>` is set on every class-made pod**, by the renderer. Policies can select a class with no admin-written label. `labels` stays for grouping several classes under one policy.

**Fixed by boxe, whatever the class says.** These protect the node, not the Guest:
- an allowed RuntimeClass (the class's must be in `sandboxRuntimeClasses`);
- `automountServiceAccountToken: false`, and no token or pod-certificate volume;
- no host namespaces and no hostPath;
- exec-only probes;
- no pod annotations of the class's or the Sandbox's choosing, so no `io.katacontainers.*` setting can be requested;
- the sandbox-node selector and toleration.

Also fixed, for simplicity: no service links, one container named `main`, the trust init container with the two ClusterTrustBundles and the CA environment variables, `networkPolicyManagement: Unmanaged`, requests equal to limits.

**Why no escape hatch.** OpenShell's `driver_config` is off by default and still needs an allowlist of pod fields. Substrate has none and is usable. boxe already has an admin-only escape hatch outside its API: a hand-written agent-sandbox `SandboxTemplate` and a direct claim (D100, D109), still policed by `boxe-sandbox-pod`.

**Rejected.** GPU (a v1 non-goal), persistent volumes, `imagePullSecrets`, per-class probe timings, a raw pod overlay.

### D123 (Q188, the user's addition): the class's security level

**Ruling.** The class has a `security` section with a `level` and, at one level, extra capabilities. The admin chooses it. A Sandbox cannot set or change any of it.

| `security.level` | For | Pod spec of container `main` |
|---|---|---|
| `NonRoot` (also when `security` is absent) | A small agent with nothing extra, such as opencode | `runAsNonRoot: true`, `runAsUser: 1000`, `runAsGroup: 1000`, pod `fsGroup: 1000`, `allowPrivilegeEscalation: false`, `capabilities: {drop: [ALL]}`, `seccompProfile: RuntimeDefault` |
| `Root` | Agents that install packages or need a few capabilities | `runAsUser: 0`, the runtime's default capability set plus `security.addCapabilities`, `seccompProfile: RuntimeDefault`. Not `privileged` |
| `Privileged` | Docker and other nested containers | `privileged: true`, `runAsUser: 0`. Every capability, the Guest's own devices, writable `/sys` and cgroups, no seccomp |

**What Docker in a Kata Guest needs today.** The only configuration shown to work in this repo is `privileged: true`:
- **`test/e2e/testdata/tunnel.yaml`, Sandbox `tun-docker`** (the `nested-docker` case of `test/e2e/tunnel_test.go`): `docker:29-dind`, `securityContext: {privileged: true}`, 2 CPU and 2Gi, and `/var/lib/docker` on a memory-backed emptyDir.
- **`examples/sandbox-base/sandbox-template.yaml`**: `privileged: true`, and a 20Gi emptyDir at `/var/lib/boxe/docker-store`.
- **`images/sandbox-base/boxe-guest-init`**: creates an ext4 image on that volume and loop-mounts it at `/var/lib/docker`, because overlayfs cannot sit on virtio-fs (`docs/findings/P0.2.md`). It then runs `dind dockerd`, which sets up cgroup v2 nesting. Loop devices, mounts and cgroup writes are what need `privileged`.
- **Storage.** Docker also needs the class's `disk` (block-backed through the loop image) and a memory limit of about 2Gi.

So a Docker class is `level: Privileged` plus `disk` plus enough memory, with an image built on `sandbox-base`. Docker with `Root` and a list of capabilities is untested here, so the ruling does not offer it.

**Why three levels and not free fields.**
- Each level is one pod shape, so there are three to test. Free `runAsUser`, `privileged` and capability fields give combinations nobody ran.
- The order is total: `NonRoot` < `Root` < `Root` with capabilities < `Privileged`. Absence is the least.
- **`addCapabilities` only adds.** A `drop` list is refused: its absence would grant more, which ADR 0008 forbids. A class that wants fewer than the default set uses `NonRoot`.
- **Any capability name may be added at `Root`.** Substrate allows twelve, because gVisor's kernel is shared with the worker. In boxe every capability acts on the Guest's own kernel. `NET_ADMIN` and `NET_RAW` change nothing outside: `boxe-node` checks the source address and redirects or drops on the host side (architecture section 4).

**Why this is safe to hand to the class.** The Guest is hostile at all times and nothing inside the VM enforces anything (architecture section 1). These levels decide what agent code can do to its own Guest. They do not decide what it can do to the node, which the fixed rules in D114 and P5.10 cover.

**The one dependency.** `Privileged` is safe only while the Kata runtime sets `privileged_without_host_devices = true` (kata-deploy does, `docs/findings/P0.2.md`). Without it, a privileged pod sees the node's devices. boxe does not check that setting today. See open point 4.

**Other things that matter for a Kata Guest.**
- **Kata annotations.** `io.katacontainers.config.*` pod annotations can change the hypervisor and Guest kernel settings where the runtime's `enable_annotations` allows. The renderer never sets one. A hand-written template still could; refusing them in `boxe-sandbox-pod` is suggested as a P5.10 follow-up.
- **Seccomp.** Kata applies a container's seccomp profile only when the runtime enables Guest seccomp. Not checked in this repo. The profile is set anyway; nothing rests on it.
- **Nested virtualisation.** No level exposes `/dev/kvm` to the Guest.
- **`NonRoot` and the base image.** `boxe-guest-init` runs `update-ca-certificates` and `mkfs` as root. It must skip both, and dockerd, when not root. The trust variables still work.
- **`NonRoot` and foreign images.** `runAsUser: 1000` is forced, so an image whose `USER` is root still starts, as UID 1000.

**Rejected.**
- **A free `securityContext`.** It is a pod fragment, and half its fields mean nothing in a VM.
- **Always privileged (the draft's "posture fixed by boxe").** Simplest, but every Sandbox would then rest on the Kata setting above, and an opencode agent needs none of it.
- **A `docker: true` switch separate from the level.** It would render the same `privileged: true`. One name for one pod shape.
- **Letting the Sandbox pick a level up to a class maximum.** A second axis for little gain; make two classes.

### D115 (Q190): what a Sandbox sets

**Ruling.** Accepted by the user. `className` (required), and optional `image`, `command`, `args`, `env`, `resources`. No labels, annotations, ports, volumes, GPU, security or policy.

**Decider's details, for review.**
- **`className`, not `class`.** It follows `runtimeClassName` and `storageClassName`.
- **Sandbox env only adds names.** A name the class or boxe already sets is refused (`EnvNotAllowed`). The class's env is therefore fixed, which is the reading that can be loosened later without breaking anyone.
- **Bounds are checked by `boxe-controller`, not at admission.** CEL in a CRD cannot read another object. A Sandbox outside its class gets no backend object and `Claimed=False` with the reason. `boxectl sandbox create` already stops at once on that condition.
- **The object's own labels and annotations are never copied down.** Platforms may label a boxe Sandbox for their own listing. Only the class reaches the pod's `boxe.dev/` labels.

**Why these five fields.** They are the intersection of what OpenShell lets a caller set and what Substrate puts in its template's container. None can choose a policy: policies select on pod labels, and none of the five touches labels.

**Rejected.**
- **Per-Sandbox ports.** A declared port is half of the ingress gate (D26). The creator would widen it. *Overturned by the user on 2026-11-30 (Q216): the creator declares the Sandbox's ports, and the IngressPolicy still decides who reaches them; see [P8.4.md](P8.4.md).*
- **Env from Secrets.** Neither project supports it. Real credentials never enter the Guest; placeholders plus policy is the pattern.
- **Size as t-shirt classes only.** Works, but multiplies classes. `resources.max` is absent by default, so a class that says nothing allows no resizing.

### D116 (Q191): the spec is immutable

**Ruling.** Accepted by the user; D111 stands. In addition: the class is read once, when `boxe-controller` first renders the Sandbox's backend objects. A later change to the class, or its deletion, does not alter or stop a running Sandbox. The status records the class's UID and generation. A Sandbox whose backend objects must be rendered again is checked against the class as it then is, and fails closed if it no longer fits.

**Why.** A pod cannot change in place, and boxe has no stop and start. OpenShell updates only stopped sandboxes; Substrate applies a template change at the next resume. Neither changes a running one.

**Rejected.** Killing Sandboxes when their class tightens. An admin can delete them; a typo in a class should not.

### D117 (Q192): policy and credentials stay separate, selecting objects

**Ruling.** Accepted by the user. No `policy`, `providers` or credential field on Sandbox or class. OpenShell's inline policy is the one part of its API boxe must not copy: the creator would choose their own egress (ADR 0004, ADR 0008). Substrate's per-Actor policy resource is covered by an `EgressPolicy` that selects `boxe.dev/sandbox: <name>` (D102). The class adds one more selection label, `boxe.dev/class` (D114).

**Guard.** Admission refuses `boxe.dev/class` on a `SandboxTemplate` or agent-sandbox `Sandbox` written by anyone but `boxe-controller`, beside P8.2's rule for `boxe.dev/sandbox`.

### D118 (Q193): no lifetime field

**Ruling.** Accepted by the user; D107 stands. Neither OpenShell nor Substrate has a TTL. A later `maxLifetime` belongs on the class, where its absence can mean an install-wide maximum.

### D119 (Q194): in place

**Ruling.** Accepted by the user: it is alpha software, so it changes in place. `spec.template` is removed, not deprecated (D95's precedent). `boxectl sandbox create --template` and `boxectl sandbox templates` go with it.

### D120 (backend): keep claims; the claim is the identity anchor

**Ruling.** `boxe-controller` keeps creating a same-named `SandboxClaim`. For each class-made Sandbox it also renders and owns two objects in the Sandbox's namespace, both named `boxe-<Sandbox UID>`: a `SandboxTemplate` holding the rendered pod, and a `SandboxWarmPool` with `replicas: 0` that references it. The claim names that pool. agent-sandbox v1.0.12 then cold-creates the Sandbox for the claim (`docs/findings/P4.2-followup.md`). The claim CRD requires `warmPoolRef`, which is the only reason the empty pool exists.

**Why not write agent-sandbox `Sandbox` objects directly, as OpenShell does.**
- **Identity.** `/sandbox/<name>` is unique today because the API server allows one claim per name. A boxe-owned direct Sandbox `x` and a direct claim `x` that adopted a warm Sandbox would be two live Sandboxes with one SPIFFE ID. Closing that means a new binding state, a new certificate extension, and either a new path segment or the end of direct claims (D100, D109).
- **Blast radius.** The binding is read by `boxe-node`, `boxe-identity` and both gateways. With claims, none of them changes. Only the reconciler does.
- **Creator stamp.** A direct Sandbox is stamped with its writer. `boxe-controller` would need a second exception like D105 and D108, on a kind whose stamp rules (D4) are already the most delicate.
- **Cost of staying.** Two small extra objects per Sandbox, garbage-collected with it.

**Rejected.**
- **Direct for everything.** Cleanest end state, and the right move when a second backend arrives or agent-sandbox changes its claim API. It is a rewrite of the enforcement plane's input, one day after P8.1 merged.
- **Hybrid: direct when a Sandbox overrides, claim when it does not.** Two identity derivations at once. This is the collision above made permanent.
- **One shared template per class and namespace for Sandboxes with no overrides.** Fewer objects, but shared ownership and a second code path. It returns, in effect, as D121.
- **Per-Sandbox env through the claim's `env` and `envVarsInjectionPolicy`.** Not explored. It cannot carry image, command or size.

**Never adopt.** As for claims (D105): a template or pool of the expected name that this Sandbox's UID does not control is left alone, and the Sandbox reports `Failed`, reason `BackendNotOwned`.

### D121 (warm pools): a namespaced `SandboxPool`, in a later package

**Ruling.** Class-made Sandboxes start cold in the first package. Warm starts return with a small namespaced kind, `SandboxPool {className, replicas}`, written by an admin or team lead in a Team's namespace. `boxe-controller` renders the class's template and an agent-sandbox warm pool from it. A Sandbox in that namespace whose spec is exactly `{className}` claims from the pool; any override starts cold. An unclaimed warm VM has no identity and no egress, as now.

**Why.**
- Any per-Sandbox image, command, env or size cannot be served by a VM that is already running. Warm pools only ever fit a Sandbox that pins nothing.
- A cluster-scoped class cannot say which namespaces get warm VMs. A namespaced object can, and replicas are a per-Team cost.
- Cold start measured 3–4 s with the image cached (`docs/findings/P0.2.md`). The requirements accept "cold starts of a few seconds".

**Rejected.** `warmReplicas` on the class (warm VMs in every namespace, or lazy pools with unclear ownership). Dropping warm pools for good.

**Until then.** An admin who needs warm starts keeps the hand-written template, pool and direct claim.

### D122 (status and reasons)

**Ruling.** Conditions stay `Claimed` and `Ready`. `Claimed=False` gains `ClassNotFound`, `ClassNotAccepted`, `ImageNotAllowed`, `ResourcesNotAllowed`, `EnvNotAllowed` and `BackendNotOwned`, and loses `TemplateNotFound` and `TemplateUnclaimable`. Status gains `class {name, uid, generation}`. `SandboxClass` gets status condition `Accepted`, written by `boxe-controller`; a class that is not `Accepted` makes no Sandbox.

## 3. Proposed spec

```go
// SandboxClass: cluster-scoped, shortName boxclass, category boxe.
// CEL: metadata.name is a DNS label of at most 63 characters.
type SandboxClassSpec struct {
    // Required. Must be one of sandboxRuntimeClasses (boxe-install), else Accepted=False.
    RuntimeClassName string `json:"runtimeClassName"`
    // Required.
    Image ClassImage `json:"image"`
    // Required.
    Resources ClassResources `json:"resources"`
    // Optional. Keys must start with boxe.dev/; boxe.dev/sandbox and boxe.dev/class refused. Max 8.
    Labels map[string]string `json:"labels,omitempty"`
    // Optional. TCP ports 1–65535 the pod declares. Max 16, unique.
    Ports []int32 `json:"ports,omitempty"`
    // Optional. listType=map, key name. Max 32.
    Env []EnvVar `json:"env,omitempty"`
    // Optional. One ephemeral volume (emptyDir).
    Disk *ClassDisk `json:"disk,omitempty"`
    // Optional. Absent means level NonRoot.
    Security *ClassSecurity `json:"security,omitempty"`
    // Optional. Exec readiness probe on main. Max 16 items of 1024 bytes.
    ReadyCommand []string `json:"readyCommand,omitempty"`
    // Optional.
    Placement *ClassPlacement `json:"placement,omitempty"`
}

type ClassImage struct {
    // Required. 1–512 bytes. Always allowed.
    Default string `json:"default"`
    // Optional. Max 32. Either exactly ["*"] (any image), or entries that are
    // each an exact repository (no tag or digest) or a prefix ending in "/".
    // Compared as literal strings, no normalisation. CEL: "*" only alone.
    Allowed []string `json:"allowed,omitempty"`
}

type ClassSecurity struct {
    // Optional. Enum NonRoot, Root, Privileged. Default NonRoot.
    Level SecurityLevel `json:"level,omitempty"`
    // Optional. Linux capability names without CAP_, from the kernel's list;
    // ALL refused. Max 41, listType=set. CEL: only when level is Root.
    AddCapabilities []string `json:"addCapabilities,omitempty"`
}

type ClassResources struct {
    // Required; cpu and memory both required and above zero.
    Default Resources `json:"default"`
    // Optional. Each value set must be >= the default (CEL, quantity()).
    Max *ResourcesMax `json:"max,omitempty"`
}
type Resources    struct { CPU, Memory resource.Quantity }  // json cpu, memory; both required
type ResourcesMax struct { CPU, Memory *resource.Quantity } // both optional

type ClassDisk struct {
    // Required. Absolute path, not under /etc/boxe, /proc, /sys or /dev.
    MountPath string `json:"mountPath"`
    // Required, above zero. The emptyDir sizeLimit.
    Size resource.Quantity `json:"size"`
}

type ClassPlacement struct {
    // Optional. ANDed with boxe's own selector; key boxe.dev/sandbox-node refused. Max 8.
    NodeSelector map[string]string `json:"nodeSelector,omitempty"`
    // Optional. Added to boxe's own toleration. Max 8.
    Tolerations []corev1.Toleration `json:"tolerations,omitempty"`
}

type EnvVar struct {
    // Required. 1–256 bytes, printable ASCII, no "=".
    Name string `json:"name"`
    // Optional. At most 8192 bytes. Literal; no $(VAR) expansion, no valueFrom.
    Value string `json:"value,omitempty"`
}

// Sandbox: unchanged outside the spec. CEL: self == oldSelf.
type SandboxSpec struct {
    // Required. DNS label, at most 63 characters.
    ClassName string `json:"className"`
    // Optional. 1–512 bytes. Must equal the class default or match image.allowed.
    Image string `json:"image,omitempty"`
    // Optional. Max 64 items of 4096 bytes. Replaces the image's ENTRYPOINT.
    Command []string `json:"command,omitempty"`
    // Optional. Max 64 items of 4096 bytes. Replaces the image's CMD.
    Args []string `json:"args,omitempty"`
    // Optional. Max 32. May not repeat a name the class or boxe sets.
    Env []EnvVar `json:"env,omitempty"`
    // Optional. Each value set must be above zero and <= the class's max.
    Resources *ResourcesMax `json:"resources,omitempty"`
}

// SandboxPool (D121, later package): namespaced.
type SandboxPoolSpec struct {
    ClassName string `json:"className"` // required
    Replicas  int32  `json:"replicas"`  // required, 0–100
}
```

### Example classes (the shape `examples/` ships)

```yaml
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: SandboxClass
metadata: {name: agent}            # a small agent, nothing extra
spec:
  runtimeClassName: kata-qemu
  image: {default: "boxe/sandbox-base:dev", allowed: ["*"]}
  resources: {default: {cpu: "1", memory: 1Gi}, max: {cpu: "4", memory: 8Gi}}
  env: [{name: BOXE_DOCKER, value: "off"}]
  ports: [8080]
---
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: SandboxClass
metadata: {name: docker}           # Docker in the Guest
spec:
  runtimeClassName: kata-qemu
  image: {default: "boxe/sandbox-base:dev", allowed: ["*"]}
  resources: {default: {cpu: "2", memory: 2Gi}, max: {cpu: "8", memory: 16Gi}}
  security: {level: Privileged}
  disk: {mountPath: /var/lib/boxe/docker-store, size: 20Gi}
  readyCommand: [boxe-guest-ready]
  ports: [8080]
```

A Sandbox is then `spec: {className: agent}`, or with overrides `spec: {className: agent, image: "ghcr.io/acme/opencode:1.4", env: [{name: MODEL, value: sonnet}], resources: {memory: 2Gi}}`.

### How each field meets "absence allows less"

| Field | When absent |
|---|---|
| class `runtimeClassName`, `image.default`, `resources.default` | Required. Without them the class is refused, and makes nothing. |
| class `image.allowed` | Only the default image runs. Any image needs the explicit `["*"]`. |
| class `resources.max` (each value) | The maximum is the default. A Sandbox may only ask for the default or less. |
| class `labels` | Only `boxe.dev/class` and `boxe.dev/sandbox`. Fewer policies can select the Sandbox, and with none it has no egress. |
| class `ports` | No port is declared, so ingress delivers to none (D26). |
| class `env`, `readyCommand`, `disk` | Nothing is added. None grants anything. |
| class `security`, `security.level` | `NonRoot`: UID 1000, no capabilities, no privilege escalation. |
| class `security.addCapabilities` | The runtime's default set only. There is no `drop` field. |
| class `placement.nodeSelector` | boxe's own selector only. Each entry narrows. |
| class `placement.tolerations` | boxe's own toleration only, so fewer nodes. |
| Sandbox `className` | Required. |
| Sandbox `image`, `resources` | The class default, which is inside every bound. |
| Sandbox `command`, `args`, `env` | The image's own, and the class's env. None grants anything: the Guest is hostile and already root. |
| pool `className`, `replicas` | Required. |
| RBAC `use` (D113) | No grant, no Sandbox. |

No field is a selector, so none can match everything when absent. If an older CRD pruned a Sandbox field, the Sandbox would run with the class default: different, never wider. `TestSandboxSchemaNoWidening` changes from "no optional field" to a list of the optional fields above, each with its absent meaning, and a new test holds `SandboxClass` and `SandboxPool` to the same list.

## 4. Impact

**Identity.** None. Class-made Sandboxes are `Claimed`. The SPIFFE ID stays `spiffe://<trust-domain>/ns/<namespace>/sandbox/<name>`. Direct agent-sandbox Sandboxes stay `/direct/<name>` and admin-only. The Sandbox Certificate contract does not change.

**Binding.** The algorithm in `docs/contracts/sandbox-binding.md` does not change. Its "Selection labels" text changes: the labels come from the class, through the rendered template, plus `boxe.dev/class`.

**Warm pools.** None for class-made Sandboxes until D121 is built. An unclaimed warm VM still has no identity. The per-Sandbox pool has zero replicas and never holds a VM.

**Admission (P5.10).** `boxe-sandbox-pod` and its rules are unchanged and stay the enforcement point: the renderer is not trusted to be right, and no security level can reach a rule it checks. `privileged` stays unchecked there, as P5.10 decided. The envtest in `internal/sandboxpod` that runs every example template also runs the renderer's output for a set of classes. New: the `use` policy (D113) and the `boxe.dev/class` guard (D117). `boxe-creator-template` and `boxe-creator-claim` are unchanged; the rendered template carries no stamp, and the stamp still travels on the claim (D105).

**RBAC.** `boxe-controller` gains create, get, list, watch and delete on `sandboxtemplates` and `sandboxwarmpools`, read on `sandboxclasses` and write on their status. It can then write any label in any namespace. It could already write any creator (D105), and `boxe-system` is admin-only. Users lose read on templates and pools, and gain read on `sandboxclasses` and `use` per class.

**Install.** The trust init container can no longer borrow the workload's image. It needs a boxe-shipped image, named by a new install setting. The operator guide says `Privileged` classes need `privileged_without_host_devices`.

**Base image.** `images/sandbox-base/boxe-guest-init` must run as UID 1000: skip the system trust store, `mkfs` and dockerd when not root. `boxe-guest-ready` already honours `BOXE_DOCKER=off`.

**boxectl.** `sandbox create <name> --class <class> [--image <ref>] [--env K=V]... [--cpu <q>] [--memory <q>] [-- command args...]`. `sandbox classes` replaces `sandbox templates`: it lists the classes the user may `use` in the namespace and the policies each would get. `get` and `list` print the class. Direct claims are still read (D109).

**What P8.1 code changes.**
- `api/v1alpha1/sandbox_types.go`: the new `SandboxSpec`, status `class`, the reasons of D122, the printer column. New `sandboxclass_types.go`. Generated deep copies and CRDs. `sandbox_crd_test.go` (the no-widening test) and a class schema test.
- New pure package (say `internal/sandboxrender`): class, Sandbox and install settings in; pod template or a typed refusal out. Unit-tested per security level, and tested against the P5.10 policy.
- `internal/sandboxreconcile/reconcile.go`: `createClaim` resolves and checks the class, renders, creates the template and pool, then the claim. `NewClaim` takes the generated pool name. Ownership checks cover the two new objects. `controller.go` watches classes and writes their `Accepted` condition.
- `internal/sandboxcli`: `commands.go` (flags, `classes`), `boxe.go` (`ResolvePool` and `IsTemplateMissing` leave the reconciler's path), `summary.go` and `print.go`.
- `internal/sandboxbinding`: no algorithm change. The GVRs stay.
- `deploy/boxe/boxe-controller.yaml` and `rbac_test.go`; a new `deploy/boxe/boxe-sandbox-class.yaml`; the template policy in `deploy/boxe/boxe-creator.yaml`.
- Tests: `reconcile_test.go`, `admission_envtest_test.go`, `TestSandboxCLI`, and every e2e suite that creates a boxe Sandbox from a template. New e2e: one Sandbox per level, checking UID and `CapEff` in the Guest, with `docker run` at `Privileged` and a refused `mount` at `NonRoot`.

**Docs.** Architecture sections 1 (the table), 4, 8 and 9. ADR 0008: D100's spec and "SandboxTemplate remains agent-sandbox's for now" are amended, and the consequences list six kinds. `GLOSSARY.md`, `docs/boxectl.md`, `docs/getting-started.md`, `docs/install.md`, `docs/operator-guide.md`, the policy cookbook (`boxe.dev/class`), the three contracts named above, `docs/plan/phase-8-resource-api.md` (a new package), `docs/decisions/README.md`. `examples/` gets class manifests, with `image.allowed: ["*"]` unless a class is locked down on purpose; one raw template stays as the admin escape hatch.

## 5. Open points for the user

1. **Warm starts (D121).** Is a cold start of a few seconds acceptable for class-made Sandboxes until `SandboxPool` is built, or must both land together? With Docker on, the Guest takes longer than the 3–4 s measured.
2. **The `use` grant (D113).** Keep it, or let every namespace use every class? It costs one admission policy and one RBAC rule per Team. It matters more now that a class can be `Privileged`. It depends on the envtest proof named there.
3. **Backend direction (D120).** Staying on claims costs two extra objects per Sandbox. Moving to direct agent-sandbox Sandboxes means ending direct claims or changing the SPIFFE path. Confirm that this waits for a second backend.
4. **`Privileged` rests on a Kata setting (D123).** Should `boxe-node` check `privileged_without_host_devices` on its node and refuse to register a privileged Sandbox pod without it? Today it is documented only.
5. **Capabilities only add (D123).** "Fewer capabilities" is the `NonRoot` level. A root class with a reduced set would need a field that lists the exact set, which makes every `Root` class spell out the defaults. Wanted?
6. **`NonRoot` runs as UID 1000, fixed.** An admin cannot choose another UID. Enough for v1?
7. **Ports on the class only (D115).** A platform cannot open a port its class did not declare.
8. **Env is add-only (D115).** A Sandbox cannot override a class's variable, for example `BOXE_DOCKER`. The alternative is "Sandbox wins".
9. **Private registries.** There is no `imagePullSecrets` field, so pulls use the nodes' credentials, also under `allowed: ["*"]`.
10. **The init image setting.** A new required key in the immutable `boxe-install` ConfigMap means replacing it on upgrade, as P5.10 did. A `boxe-controller` flag avoids that but is a second place for install settings.

## Not verified

- OpenShell facts come from the research notes; the repo was not re-read. The notes mark the image allowlist and create-time validation as unverified. Neither changes a ruling.
- That agent-sandbox accepts a pool and template name of 41 characters and cold-creates from an empty pool the controller made itself. The second is shown for a hand-made pool in `docs/findings/P4.2-followup.md`.
- The `authorizer` check with a namespaced RoleBinding (D113).
- CEL `quantity()` comparisons in the class CRD on the 1.37 floor.
- Whether the Kata runtimes boxe uses apply seccomp in the Guest, and which annotations their `enable_annotations` admits.
- Docker in the Guest at level `Root` with added capabilities. Only `privileged: true` was run (P0.2, `tun-docker`).
- That `sandbox-base` starts as UID 1000 once `boxe-guest-init` skips its root-only steps.
