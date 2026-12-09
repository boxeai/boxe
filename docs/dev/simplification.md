---
docsite: false
---

# Simplifying boxe

A working list of what could be removed or collapsed, for the owner to decide item by item. Nothing here is decided or built. Each item changes a documented guarantee or contract, so it needs a decision before any code. When an item is decided, move it to [the roadmap](roadmap.md) or delete it here.

Sizes are non-test Go lines, measured on `main` in December 2026: about 45,000 in total, with 30,000 lines of e2e tests, 18 admission policies, 5 CAs and 9 deployed components.

## What stays

These are the product; no item below touches them:

- credentials injected or re-signed at the gateway, never in the Guest;
- the policy engine and its offline tests (`boxectl test`, `explain`, `lint`);
- the microVM boundary (Kata as a RuntimeClass).

## The list

Ordered by payoff. "Kind" says whether the item is mostly a decision or mostly engineering.

### 1. Make ingress for People optional, or cut it

- **Kind:** decision.
- **Removes from the core:** OIDC login, per-hostname certificate minting, session cookies, the ingress serving CA. Roughly `internal/personauth` (1,200 lines) and much of `internal/ingress` (2,300).
- **Also closes:** three open questions on the roadmap (hostname scheme, public trust for ingress, cross-Sandbox request forgery).
- **Keeps:** Service and Sandbox callers, which need none of it.
- **Costs:** people reach a Sandbox port through `kubectl port-forward` or their own ingress.
- [ ] Decide: keep, make a separate module, or cut.

### 2. Remove the escape hatch

- **Kind:** decision.
- **Removes:** hand-written templates and direct claims as a supported path, the `direct/` identity form, and the admission policies that exist only to police that path (creator stamp on claims and agent-sandbox Sandboxes, parts of the class-label and sandbox-label guards).
- **Leaves:** one front door, a `Sandbox` made from a `SandboxClass`.
- **Costs:** admins cannot run a pod shape the class cannot express.
- **Open:** exactly which of the 18 policies go; not yet counted.
- [ ] Decide.

### 3. Retire the CRD skew guard when the API is frozen

- **Kind:** decision; a security trade-off.
- **Removes:** the schema sentinel, the canaries, the revision guard, the LIST gate and the status-write guards (`internal/policyschema`, 850 lines, plus logic in both gateways and the controller).
- **Why it could go:** it exists because fields whose absence allows more were still being added to v1alpha1. The API rule already says such a field ships in a new version; a released API then has nothing to guard.
- **Costs:** no protection against a deliberately downgraded CRD.
- [ ] Decide, at the API freeze.

### 4. Fewer CAs, and rotation by cert-manager

- **Kind:** engineering, after a check.
- **Removes:** some of the five CAs (component and Sandbox identity could share one, told apart by SPIFFE path), the per-minute rotation CronJob and the Guest bundle joiner (`internal/carotation`, 780 lines).
- **Costs:** less separation between trust domains, and a dependency on trust-manager.
- **Open:** whether trust-manager can reproduce the overlap rules the rotation job enforces (publish before sign, age-in, age-out). Not checked.
- [ ] Check trust-manager, then decide.

### 5. Move the console and `boxectl` out of the security core

- **Kind:** engineering, small risk.
- **Changes:** `console`, `sandboxcli`, `ctl`, `lint` and `policyfile` (about 9,000 lines) into their own module, so that what a reviewer audits is half the size. Nothing is cut.
- [ ] Decide.

## Left out on purpose

- **Replacing Envoy with a Go proxy.** It would delete the xDS, SDS and connection-pool subtleties, but it rewrites the most security-sensitive path for a modest gain.

## Suggested order

1. Items 1 and 2: decisions that shrink the surface at once.
2. Items 3 and 4 at the API freeze.
3. Item 5 whenever convenient.
