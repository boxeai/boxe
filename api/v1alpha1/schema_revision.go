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
const SchemaRevision = 3

// ReasonSchemaOutdated is the Accepted condition's reason on every policy
// while the cluster's EgressPolicy CRD has a schema revision lower than
// SchemaRevision, or none: boxe-egress then decides no policy and denies all
// egress (D25). boxe-controller reports it; it does not enforce it.
const ReasonSchemaOutdated = "SchemaOutdated"

// ReasonSchemaSentinelInvalid is the Accepted condition's reason on every
// policy while the EgressPolicy schema sentinel (SchemaSentinel) is missing,
// or pruned in what the API server serves: boxe-egress then trusts no
// EgressPolicy LIST and denies all egress (D80). boxe-controller reports it.
const ReasonSchemaSentinelInvalid = "SchemaSentinelInvalid"
