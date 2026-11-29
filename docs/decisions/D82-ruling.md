# D82 ruling: third-party writes to an EgressPolicy during a CRD skew window

Note: when built, option B should cover IngressPolicy as well as EgressPolicy (P5.7). P4.6 has since taken SchemaRevision 5 for `sandboxToken`, and ADR 0006 takes 6, so the non-pruning schema becomes revision 7 (and the CRD guard refuses going below 7).

Status: **decided by a Fable decider on 2026-11-29, conditional on a proof not yet run; awaiting the user's review. Not built.** The question and the original proposal (option A) are in `docs/decisions/P2.2.md` on the phase 2 branch. The phase 2 session marked it "proposed, awaiting the user"; on 2026-11-29 the user asked for a Fable decider to rule on A against the alternatives below.

## Ruling

B plus a narrow C, with B conditional on a proof that has not been run:

- Mark every object node under the EgressPolicy `spec` `x-kubernetes-preserve-unknown-fields: true`.
- Bump `SchemaRevision` to 5, meaning "non-pruning schema".
- Add one ValidatingAdmissionPolicy on the EgressPolicy CRD that refuses lowering the schema-revision annotation.

A is rejected. If the B proof fails, fall back to C alone plus the documented residual, and return D82 to the user.

## Options considered

- **A (D82 as proposed):** a new package P2.7. Every EgressPolicy carries a mandatory annotation listing its widening fields. The gateway rejects a mismatch, a ValidatingAdmissionPolicy refuses writes that drop fields, and lint checks the annotation.
- **B (stop the pruning):** preserve unknown fields under `spec`, so an older CRD can't strip anything. The gateway stays the strict validator (D25).
- **C (guard the CRD):** one ValidatingAdmissionPolicy on the CRD refusing a schema-revision downgrade.
- **D:** defer, and accept the residual.

## Reasons

- B removes the mechanism (pruning) instead of detecting its effects. It covers every writer, write-time pruning, and an API server lagging behind in HA. Only boxe has to do anything.
- B's gap is the CRDs shipped before it: revisions 1–4 still prune. C refuses an accidental re-apply of an old manifest. D25 already denies all egress below revision 5, so the window is fail-closed for traffic; C stops it opening for writes.
- The timing is right: there are no tags yet and v1alpha1 is unreleased, so no shipped CRD needs migrating. The install already uses ValidatingAdmissionPolicies (`deploy/boxe/boxe-creator.yaml`).
- Typos still fail closed. The gateway rejects unknown fields as `Invalid` (`decodePolicy`, `internal/egress/schema.go`), and the controller's `Accepted` condition and `boxectl lint` report them.
- An actor who removes the ValidatingAdmissionPolicy or crafts a CRD is a cluster admin, out of scope.

## Changes to D25, D80 and D81

- **D25:** kept. Revision 5 gains the meaning "non-pruning". The `Invalid` rule becomes the only unknown-field check, since the API server no longer warns.
- **D80:** kept whole. The sentinel gains one unknown canary field at each preserved object node, so the LIST gate proves from data that the decoder is not pruning. It remains the defence against pre-5 and stripped CRDs.
- **D81:** kept whole. The `/spec` test op is cheap and covers pre-5 windows. Simplify nothing until B has survived a release.
- The strip variants of `TestRoutes/crd-skew` must also remove the preserve markers, or they no longer strip anything.

## Verification required before it counts as done

1. **First.** An envtest adapted from `TestStatusWritesUnderSkew`: a preserve-marked CRD and a policy with routes. Remove `routes` from the schema but keep the markers, then label, merge-patch the status and apply-patch. The stored spec must be byte-equal after the restore. If this fails, B is dead.
2. The same test with a marker missing on one nested node, confirming that pruning resumes there. Then a generator test asserting that every object node under `spec` carries the marker.
3. Known-field validation and CEL rules still reject bad values. `TestCRDSchema` passes. The sentinel with its canaries can be created and reads back intact.
4. A misspelled field is accepted by the API server, marked `Invalid` at the gateway, and its hosts are denied.
5. Applying a revision-4 CRD over revision 5 is refused by the ValidatingAdmissionPolicy. A fresh install and a same-revision re-apply pass.
6. The `crd-skew` e2e with the invariant prober: no 200 on a route miss, and stored specs unchanged across windows.

**Assumed, not known:**

- that decoding from storage honours preserve-unknown-fields the same way request decoding does;
- that pruning resumes in nested nodes that declare `properties`;
- that CEL rules behave the same on preserved nodes.

## Residual risk

- A deliberate downgrade below revision 5 with the guard removed: third-party writes strip, as today.
- Unknown fields are no longer rejected at `kubectl apply`; the feedback comes later, through the condition and lint.
- A CRD at revision 5 or above with its markers removed by hand: the canary denies all egress, but writes made in that window still strip.

## Rejected

- **A:** it's the only option that detects past stripping. But every author and every tool must keep an annotation correct forever, it needs a new package, ValidatingAdmissionPolicy, lint rule and reason, and a wrong annotation breaks a valid policy.
- **C alone:** it prevents accidents only. A deliberate downgrade or a lagging API server still strips silently.
- **C's schema-diff half** (CEL over the CRD schema for dropped fields): unnecessary under B, and CEL over the recursive schema type is unproven.
- **D:** the residual is silent, permanent widening, and B is cheap now, before release.
