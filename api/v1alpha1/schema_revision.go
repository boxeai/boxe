package v1alpha1

// EgressPolicyCRDName is the name of the EgressPolicy CustomResourceDefinition.
const EgressPolicyCRDName = "egresspolicies." + "boxe.samueltorres.github.io"

// SchemaRevisionAnnotation is the annotation on the EgressPolicy CRD that
// names the revision of its schema. It is set by a marker on EgressPolicy
// (+kubebuilder:metadata:annotations), so `make generate` writes it into the
// CRD.
const SchemaRevisionAnnotation = "boxe.samueltorres.github.io/schema-revision"

// SchemaRevision is the EgressPolicy schema revision this code was built
// against. It must equal the CRD's annotation (TestSchemaRevision) and is
// bumped whenever a field is added whose absence allows more: an API server
// holding a CRD older than revision 7 prunes such a field and the policy
// then allows more than was written. From revision 7 the schema is
// non-pruning (D82), but a gateway built for a field must still not decide
// on a CRD that cannot validate it. boxe-extproc refuses to decide any policy while the
// cluster's CRD carries a lower revision, or none (docs/dev/architecture.md
// section 5; decision D25).
//
// Revisions:
//
//	1  P1.3: hosts, ports, the three rule kinds
//	2  P2.2: routes on http and https rules, and their paths
//	3  P2.4: credential on http and https rules (decision D51: with it
//	   pruned, rules that disagree on a credential no longer conflict, so
//	   hosts their conflict denies would be allowed)
//	4  P3.4: credential.awsSigV4 on https rules. DECISION(P3.4): treated as
//	   widening, conservatively: pruned, an awsSigV4 rule would reach the
//	   gateway as an empty credential (invalid, so denied today), and a
//	   gateway built for it must not decide on a CRD that cannot hold it
//	5  P4.6: credential.sandboxToken on https rules. Widening as revision 4
//	   (P4.6 follows P3.4): pruned, it reaches the gateway as an empty
//	   credential, and a gateway built for it must not decide on a CRD
//	   that cannot hold it
//	6  P5.9 (D95): credential replaced in place by effects (replaceHeaders
//	   with credentialUri or sandboxJwt, resignAwsSigV4, sandboxToken), with
//	   no compatibility fields: v1alpha1 is unreleased. effects is widening
//	   as credential was (D51); each union member (replaceHeaders, its
//	   credentialUri and sandboxJwt, resignAwsSigV4, sandboxToken) is
//	   counted widening as P3.4 counted awsSigV4: pruned, it leaves an
//	   empty union, which the compiler refuses, and a gateway built for it
//	   must not decide on a CRD that cannot hold it
//	7  P5.12 (D82): the non-pruning schema. Every object node under spec
//	   carries x-kubernetes-preserve-unknown-fields (hack/crd-preserve), so
//	   an API server holding this CRD, or a later one stripped of fields
//	   but not of its markers, never prunes a field on read or on write.
//	   No field is added. The ValidatingAdmissionPolicy boxe-crd-revision
//	   (deploy/charts/boxe/templates/boxe-crd-guard.yaml) refuses lowering this annotation,
//	   so an older, pruning CRD is not applied over this one by accident
const SchemaRevision = NonPruningSchemaRevision

// NonPruningSchemaRevision is the revision that made the EgressPolicy spec
// schema non-pruning (D82). It adds no field, so TestSchemaRevision holds
// SchemaRevision to the newer of it and the newest widening field.
const NonPruningSchemaRevision = 7

// SchemaOutdated and SchemaSentinelInvalid were Accepted reasons while the
// CRD skew guard denied everything (D25, D80). D81 retired them: a status
// write under an older schema stores the policy pruned, so boxe-controller
// writes no status then, and reports the skew by its gauges
// boxe_egress_policy_crd_schema_outdated and
// boxe_egress_policy_schema_sentinel_invalid.
