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
// holding an older CRD prunes such a field and the policy then allows more
// than was written. boxe-extproc refuses to decide any policy while the
// cluster's CRD carries a lower revision, or none (docs/architecture.md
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
//	   must not decide on a CRD that cannot hold it. D82's non-pruning
//	   schema takes revision 7
const SchemaRevision = 6

// SchemaOutdated and SchemaSentinelInvalid were Accepted reasons while the
// CRD skew guard denied everything (D25, D80). D81 retired them: a status
// write under an older schema stores the policy pruned, so boxe-controller
// writes no status then, and reports the skew by its gauges
// boxe_egress_policy_crd_schema_outdated and
// boxe_egress_policy_schema_sentinel_invalid.
