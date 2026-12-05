---
title: Roadmap
weight: 4
description: Open work and open questions. Nothing here is built.
---

# Roadmap

Everything on this page is open; nothing here is built. When you finish an item, remove it in the same commit. The rest of the docs describe only what exists.

## Before v1

### Rotation and operations

- **Guests that outlive an interception root.** A Guest's bundle file follows the Guest bundle, but a process keeps the roots it loaded, and the system store (filled at start) and nested containers already running (bind-mounted) do too, so a Sandbox older than the interception CA's 7-day age-in can fail inspected TLS once a new root signs; it is only warned (`TrustBundleStale`). Refreshing the system store and nested containers would narrow it to long-lived processes.
- **CA rotation e2e for every CA.** The rotation proofs from inside a Guest cover the Sandbox CA and the interception CA; the component, token issuer and ingress serving CAs are covered by unit tests and the shared mechanism, not each by its own e2e case.
- **`boxectl lint` and `explain` for IngressPolicy.** `boxectl test` decides IngressPolicies offline; lint checks and `explain` cover EgressPolicies only.

### Hardening

- **google/nftables release.** `go.mod` pins a commit on its main branch for the owned-table flags; move to the first release that has them.
- **Other tables and routing.** `boxe-node` compares its own table exactly, but checks other tables only for device hooks on pod interfaces, and does not check policy routing or routes (see the residual risks in [security](../security.md)).
- **Warm pools naming a rendered template.** A `SandboxWarmPool` may name any `SandboxTemplate` in its namespace, including the `boxe-<uid>` template `boxe-controller` rendered for a boxe Sandbox, so whoever may write warm pools and claims can run a pod with that class's labels (and its class policies) without `use` on the class. `boxe.dev/sandbox` is not affected: it follows the claim's name. Suggested fix: only `boxe-controller` may create a warm pool naming a template it rendered.
- **Pods with a Sandbox owner reference.** A pod with a controller owner reference to a Sandbox that has no pod binds as that Sandbox and could take its identity; anyone who may create pods in the namespace can write one. Suggested fix: only the agent-sandbox controller may create pods with Sandbox owners.
- **Flaky gate case.** `TestGateListenerGone/listener-gone-nothing-leaks` failed once in a full gate (egress did not come back through the replacement gateway pod within 180 s; nothing leaked) and passed alone straight after, in 3.5 s. Probably timing under the full gate's load; not investigated.
- **Flaky failure case.** `TestFailureModes/api-unreachable/boxe-ingress` failed once in a full gate: after the API block was lifted, ingress to the Sandbox did not come back. Run alone straight after, it passed (recovery 7.6 s after the lift). Not investigated.
- **AWS `sub` check, live red run.** The threat matrix row for using another Team's role has not been run with its mitigation removed on the AWS side.
- **Provider pinning, end to end.** The gateway accepts a Credential Provider only with the SPIFFE ID its `credentialProviders` entry pins. A unit test covers it; no e2e test shows a provider with the wrong identity refused, because a test cannot change the immutable `boxe-install` without restarting the gateway. Needs a gate step that installs a second selection.
- **Hour-long fuzz runs.** `make fuzz FUZZTIME=1h`, every target.
- **Fresh-cluster guide run.** Follow the install guide and quickstart as written on a cluster built from nothing.
- **Install through Flux and Argo CD.** The chart is tested with Helm 4 on kind; no test installs or upgrades it through Flux (`crds: CreateReplace`) or Argo CD.
- **Publish the chart and images.** No release builds the images for arm64 and amd64, packages the chart with `version` and `appVersion` set, and pushes both to an OCI registry.
- **Console walk-through.** Walk every console view on kind and add the console e2e to the gate's sign-off.

### EKS and real AWS

Everything so far runs on kind, with AWS simulated by Floci. These need a real cluster and account:

- **EKS cluster.** EKS 1.37+ with a sandbox node group on an Intel family with nested virtualisation, Kata with Cloud Hypervisor, the VPC CNI without security groups for pods, IMDS hop limit 1, PodCertificates served.
- **Suite on EKS.** The full e2e suite and threat matrix, with attention to nftables coexistence with the VPC CNI, including the ingress-delivery packet mark, and to the node kernel: AL2023's 6.1 kernel has no owned, persistent nftables tables, so `boxe-node` runs the table unowned there; 6.12 has them. The VPC CNI's network policy agent puts tc programs on pod veths and must be off on sandbox nodes. The gate's VM-memory secret scan finds Guest RAM through QEMU's huge pages and needs another method on Cloud Hypervisor. Docker storage needs a block-mode PVC there.
- **Real IRSA-style flow.** Publish the issuer's discovery document and JWKS at a public HTTPS URL, register it as an IAM OIDC provider, and show: a Guest lists a bucket with credentials AWS issued for its token; a Sandbox in another namespace naming the same role is refused by AWS; CloudTrail shows the Sandbox name as session name; issuer key rotation keeps working. AWS's own trust-policy evaluation and OIDC fetch rules are unproven until then.
- **Ingress for external Callers.** If per-hostname minting survives on the external path, add a per-source limit on new names before the hostname scheme is called stable.

## After v1

Roughly in order of how soon they pay off.

- **Policy advisor.** Turn denied requests from the decision log into proposed rules for a person to approve.
- **Refreshing credentials.** OAuth refresh, GitHub App installation tokens, token exchange, as new Credential Providers.
- **Protocol-aware rules** for MCP and GraphQL. Needs request bodies and a parser per protocol.
- **Query constraints on routes.** Routes match method and path, never the query string, so `?action=` APIs, S3 subresources (`?acl`, `?delete`) and GraphQL over GET cannot be told apart. The field's absence would allow more, so it can be added to v1alpha1 only before release; after that it needs a new API version.
- **A2A between Sandboxes as a documented pattern.** The transport exists.
- **Egress rate and bandwidth limits, quotas.**
- **Hostname-bound raw TCP** (SSH, databases), with no inspection or injection.
- **RAM snapshot and restore.** The identity model already allows it; needs Kata support or another VM launcher.
- **Policy-aware model router.**
- **Vault and AWS Secrets Manager providers.**
- **Presigned URLs, SigV4A and chunk-signed uploads** (`STREAMING-AWS4-HMAC-SHA256-PAYLOAD`).
- **`imagePullSecrets` on classes.** Pulls use the nodes' credentials today.
- **A maximum lifetime on classes.**
- **Follow agent-sandbox** if its planned identity association and claim-time network policy land in a compatible shape.

Never possible in this design: per-program rules ("only `curl` may reach this host"), because they would trust something inside the Guest.

## Open questions

- **API group name.** `boxe.samueltorres.github.io` is a default, not agreed.
- **Ingress hostname scheme.** `<port>-<sandbox>.<namespace>.<ingress-domain>` is a default, not agreed; it depends on the two questions below.
- **Public trust for ingress.** A public CA cannot mint a certificate per hostname, so how external Callers trust the Ingress Gateway is unsettled.
- **Cross-Sandbox request forgery.** The ingress domain is one browser site, so a page served by Sandbox A can make a browser send B's session cookie to B: those requests are same-site, so `SameSite=Lax` does not stop them. Host-only cookies only stop A from reading B's cookie. Options: put the ingress domain on the public suffix list, or serve Sandboxes from per-Sandbox registrable domains.
- **Console scale.** The console holds everything in memory, fine for hundreds of Sandboxes. Whether thousands is a goal would be an architecture question.
- **Rulings awaiting the user's review.** These are built and stand unless the user overturns them:
  - `boxe-controller` copies the creator stamp onto the claims it creates, rather than impersonating the creator;
  - only `boxe-controller`, at create, may put a boxe Sandbox owner reference on a claim;
  - the same-named claim stays the backend and identity anchor, with a rendered template and empty warm pool;
  - the Sandbox status reasons (`ClassNotFound`, `BackendNotOwned` and the rest);
  - a narrowing resets all of a Sandbox's tunnels, at once and after 90 s, and `boxe-node` fails DNS and delivery closed while it cannot prove its API view fresh.
  - a `credentialProviders` entry names a service account in `boxe-system`, not a SPIFFE ID;
  - `boxe-node` builds its table unowned on kernels before 6.9 by default (`-table-owner=auto`), rather than keeping such nodes tainted;
  - a pod veth with a hook that acts before the rule set is set down (quarantined) until the hook is gone, and a table held by another owner quarantines every pod veth on the node;
  - CNIs that put tc, TCX or XDP programs on pod veths are not supported on sandbox nodes, with no allowlist;
  - the not-enforcing taint stays `NoSchedule`: Sandboxes already running on a node whose table was tampered with are not evicted.
