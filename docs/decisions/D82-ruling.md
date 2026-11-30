# D82 ruling: third-party writes to an EgressPolicy during a CRD skew window

Note: when built, option B should cover IngressPolicy as well as EgressPolicy (P5.7). P4.6 has since taken SchemaRevision 5 for `sandboxToken`, and ADR 0006 takes 6, so the non-pruning schema becomes revision 7 (and the CRD guard refuses going below 7).

Status: **decided by a Fable decider on 2026-11-29; approved by the user (Q211); built in P5.12** (see [As built](#as-built-p512)). The proof (verification 1) passed, so B stands. The question and the original proposal (option A) are in `docs/decisions/P2.2.md` on the phase 2 branch. The phase 2 session marked it "proposed, awaiting the user"; on 2026-11-29 the user asked for a Fable decider to rule on A against the alternatives below.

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

## As built (P5.12)

Schema revision 7 (`v1alpha1.SchemaRevision`, `NonPruningSchemaRevision`), on EgressPolicy and IngressPolicy:

- **B, the markers.** `hack/crd-preserve`, run by `make generate` after controller-gen, adds `x-kubernetes-preserve-unknown-fields: true` to every object node under `spec` (`spec` itself included; maps, which keep every key already, are left alone) in both policy CRDs, as a line inserted after the node's `type: object`, so the rest of controller-gen's output is unchanged. `metav1.LabelSelector` is an external type that kubebuilder markers cannot reach, hence a generator step rather than markers. 21 EgressPolicy nodes and 8 IngressPolicy nodes. `TestCRDNonPruning` and `TestIngressCRDNonPruning` fail on any object node without the marker, and on any status node with one.
- **The canaries (D80 amended).** Each sentinel carries `boxeSchemaCanary: D82` at every preserved object node it can reach (`v1alpha1.SchemaCanaryNodes`, `IngressSchemaCanaryNodes`), and `policyschema.Schema.CheckSentinel` holds each one intact. The typed sentinels cannot hold an unknown field, so `policyschema` adds the canaries and the install manifests are written from it. The EgressPolicy sentinel gained an appended `tlsPassthrough` rule (`sentinel.invalid`, port 9), so a canary sits on that node too. Three EgressPolicy nodes carry no canary: `resignAwsSigV4` (and its `endpoint`) and `sandboxToken` under `http` effects, which the CRD refuses on http rules, so no stored policy holds them and the sentinel cannot set them (the precedent of P2.G for the widening fields).
- **C, the guard.** `deploy/boxe/boxe-crd-guard.yaml`: the ValidatingAdmissionPolicy `boxe-crd-revision` and its binding. On UPDATE of the EgressPolicy CRD (by `resourceNames`), it refuses a revision lower than the stored one, and a missing or unreadable one while the stored one is readable. A same-revision re-apply and an upgrade pass; a CRD whose stored annotation is missing or unreadable may be updated to anything (an install from before the annotation); CREATE is not checked. It is in `deploy/kustomization.yaml` after the sentinels, and `make deploy` and `make gate` apply it with `deploy/boxe/`.
- **D25.** The gateway and boxe-controller now require revision 7, through the same constant. `boxectl version` prints 7.
- **Unknown fields.** The API server accepts and keeps them. `decodePolicy` rejects such an EgressPolicy as Invalid (unchanged), `ingresspolicy.Decode` refuses such an IngressPolicy (unchanged), and boxe-controller's `Accepted` condition names the field. `boxectl lint` and `check` used the CRD's own pruning to find unknown fields; they now prune against the schema with its markers cleared (`internal/policyfile`), so they report them as before, with the message `unknown field: the API server keeps it (D82), and boxe refuses the policy as Invalid`.
- **D81** is kept whole, and the skew tests that strip the CRD (`TestStatusWritesUnderSkew`, `TestWatcherIngressCRDSkewGuard`, `TestIngressStatusEnvtest`, `TestRoutes/crd-skew`, `TestIngressCRDSkew`) now also remove the markers, modelling a CRD from before revision 7. The e2e downgrade windows (`TestRoutes/crd-skew`, `TestAudit/schema-skew-reported`) suspend the guard by deleting its binding, as the cluster admin of the residual would, and re-apply it after.
- **Sandbox and SandboxClass** are not covered: the ruling names the policy kinds only, and ADR 0008 shapes them so that a pruned field allows less. They keep pruning and refusing unknown fields (`TestOtherCRDsPrune`).

### Verification

1. `TestNonPruningUnderSkew` (envtest, `internal/egress`): a policy with routes, the CRD stripped of `routes` with its markers kept; the routes are served on read, and a label, a merge patch and an apply patch of status and a read-modify-write update all leave the stored spec byte-equal, before and after the restore. Passed: B stands.
2. The same test with the marker removed from the `https` rule node: `https` routes are pruned on read and lost across the writes, `http` routes are kept. `TestCRDNonPruning`/`TestIngressCRDNonPruning` are the generator tests.
3. `TestCRDSchema`: every known-field and CEL case still refuses as before; the former unknown-field cases are now accepted and stored with the field kept, and a case with an unknown field next to a bad known value is still refused for the value. The sentinel with its canaries is created with strict field validation and reads back intact.
4. `TestWatcherCRDSkewGuard`: a policy with a misspelled `rotues` under the current CRD is accepted by the API server, rejected as Invalid with the field named, and its host denied. `TestLoad`/`TestRun` (`internal/policyfile`, `internal/lint`): `boxectl` still reports unknown fields.
5. `TestCRDRevisionGuard` (envtest, `api/v1alpha1`): an install at revision 6 is upgraded under the guard; applying revisions 1, 4, 5 and 6 over 7 is refused, as are lowering, removing or garbling the annotation; a same-revision re-apply, a same-revision CRD stripped of a field, a fresh install and an upgrade to 8 pass, after which 7 is refused.
6. e2e on kind (VM `boxe`): the skew suites passed, then a full `make gate` with 37 suites passed and one failure, `TestCredentials`, whose case expected the API server to refuse the old `credential` field; it now checks that the API server accepts it and `boxectl lint` reports it, and passed when re-run. `TestRoutes/crd-skew` gained `downgrade-refused` (with the guard in force, lowering or removing the revision and applying the revision-1 CRD are refused, and nothing changes) and two `routes-stripped-markers-kept` cycles (the CRD at revision 7 stripped of routes, markers kept: the sentinel with its canaries stays intact, egress is decided throughout, a route miss is still 403, a label written on every policy in the window, stored specs unchanged after the restore). `TestIngressCRDSkew` gained `selector-stripped-markers-kept`, the same for IngressPolicy. The prober invariants are unchanged.

The three assumptions held in envtest (kube-apiserver 1.37): decoding from storage honours the markers as request decoding does (the routes are served under the stripped CRD); pruning resumes in a nested node that declares `properties` without the marker; CEL rules on preserved nodes behave as before (`TestCRDSchema`).

### Open points for the user

Both answered by the user on 2026-11-30: the first as Q217 (not needed: upgrade/downgrade safety is deferred while boxe is alpha; nothing built), the second as Q218 (built in P5.13, see [As built (P5.13)](#as-built-p513)).

- **The guard does not cover IngressPolicy** (answered: Q217, not needed while boxe is alpha). The ruling's C refuses lowering the EgressPolicy CRD's schema-revision annotation; the IngressPolicy CRD has none (P5.7 decision 6: one is added with the first new widening IngressPolicy field). Guarding it needs that annotation (with which number, and whether boxe-ingress checks it as boxe-egress does) or another check on the CRD, which is a choice the ruling does not make. Built: B for IngressPolicy, markers and canaries; not built: C for it.
- **boxe-node decodes EgressPolicies leniently** (answered: Q218). Its DNS relay and the D97 narrowing comparison read policies through a typed client, which drops unknown fields. Before D82 a field boxe-node did not know could only come from a newer CRD; now any typo is stored. A policy rejected as Invalid at the gateway can therefore look valid, and wider, to boxe-node: for example, a misspelled `matchLabels` reads as an empty selector, so the DNS relay answers that policy's hosts for every Sandbox in the namespace (traffic is still denied by the gateway), and D97 sees no narrowing when a policy turns Invalid this way, so passthrough streams it allowed are not reset. Not in the ruling; not changed.

## As built (P5.13)

Q217 (the guard for IngressPolicy) is not built: the user defers upgrade and downgrade safety while boxe is alpha.

**Q218: boxe-node decodes strictly.**

- The gateway's decoder moved to `policy.Decode` (with `policy.DecodeAll`); `boxe-egress` and `boxe-controller` call it as before. boxe-node now watches EgressPolicies unstructured (dynamic client) and its `PolicyCache` decodes them with it, drops the schema sentinel, and compiles with the problems as `invalid`, as the gateway does. A policy holding a field this build does not know is rejected as Invalid: the DNS relay answers none of its hosts, and its slots are only the deny the gateway decides for them; its selector, as decoded, still selects, so a misspelled `matchLabels` makes its hosts denied, never resolved, for every Sandbox of the namespace. A valid-to-Invalid change replaces allowing slots with deny slots, which `policy.Additive` counts as a narrowing, so D97 resets the Sandbox's streams.
- Other readers: boxe-controller already decoded strictly. The console and `boxectl` (`sandbox get`, `classes`) decoded with a typed conversion; they are reporting paths. They now decode with `policy.Decode` (and `ingresspolicy.Decode` for IngressPolicies) and show such a policy `Accepted: False`, `Invalid`, source `computed`, unless its status already says it is not accepted (as `boxectl` shows an IngressPolicy its own validation refuses, P5.6). The console's explain decides nothing while a cluster policy is Invalid this way, as for any other invalid policy.
- Tests: `internal/nodeagent` `TestPolicyCacheUnknownFieldInvalid` (a `matchLabel` typo: no DNS answer for any Sandbox, no allowing slot, rejected Invalid; the sentinel dropped) and `TestNarrowingOnPolicyTurningInvalid` (the typo resets the held streams, D97); both fail with the lenient decode. `internal/console` `TestPolicyWithUnknownFieldReportedInvalid`, `internal/sandboxcli` `TestEgressPolicyWithUnknownFieldShownInvalid`. e2e `TestFailureModes/policy-selector-misspelled-with-open-connections`: EgressPolicy `fm-typo`, the only rule for `www.example.net`, re-applied with `matchLabel` while a passthrough stream to it is held; the stream is reset within 5 s, `www.example.net` does not resolve for the Sandbox, neither while the misspelled selector names its profile nor while it names another, and boxe-controller reports the policy Invalid.
