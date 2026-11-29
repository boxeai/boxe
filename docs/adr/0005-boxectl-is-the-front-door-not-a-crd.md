---
status: superseded by 0008
---

# `boxectl sandbox` is the front door; there is no boxe Sandbox CRD

Getting a working Sandbox means knowing three projects' objects: an admin's `SandboxTemplate`, the user's `SandboxClaim`, and the `EgressPolicy` and `IngressPolicy` that select it by label. Nothing puts them in one place, and nothing tells the user whether the Sandbox they got can actually reach anything. OpenShell solves this with one `openshell sandbox create` call to its gateway, which creates an agent-sandbox `Sandbox` and keeps its own record in a database. We want the same ease, without a second store and without a new object that could choose a Sandbox's policy.

So `boxectl` gains `sandbox` commands that run on the user's own kubeconfig. `create` writes an ordinary `SandboxClaim` from a named template, as the user, and then waits until boxe has wired the Sandbox: it is bound, its certificate has been issued, and the policies that select it are listed with their `Accepted` condition. `get` and `list` print the same summary (identity, policies, ingress hostnames, warnings such as "no EgressPolicy selects this Sandbox: no egress"). `shell` and `exec` go through the Kubernetes API, as before.

## Considered options

- **A boxe `Sandbox` CRD that expands into a claim and its wiring.** Declarative and GitOps-friendly, but it adds a second name for identity and audit to follow, and an object whose fields could pick the policy, which today only admins and team leads choose through templates. Can still be added later on top of the same summary code.
- **A boxe API server or gateway that creates Sandboxes**, as OpenShell does. A new component that has to impersonate users and keep state. Not needed while the client can do it with the user's own credentials.

## Consequences

- No architecture change to identity, policy or RBAC: the claim is created by the user, so the creator stamp and the audit log name the user without impersonation.
- `boxectl sandbox create` takes a template, a name and a namespace, and nothing that sets labels or policy. Making a new kind of Sandbox easy is the admin's job: a template per use.
- The summary is read from Kubernetes (Sandbox, pod, policy status, certificate issuance as recorded by `boxe-node`), so it is only as fresh as those objects. It reports; it never decides. The gateway and node still enforce on their own.
- `boxectl` stops being offline-only: the policy commands stay offline, the `sandbox` commands need cluster access.
