package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// The schema sentinel (docs/architecture.md section 5, decision D80): one
// EgressPolicy that sets every field whose absence allows more, at every
// schema path where it exists, to fixed values. An API server decoding
// EgressPolicies under an older schema prunes those fields from the sentinel
// in the same response as from every other policy, so a LIST whose sentinel
// is intact was decoded under a schema that knows them. boxe-egress trusts a
// LIST only then (internal/policyschema).
//
// The sentinel is never a policy: the gateway, boxe-controller and boxectl
// drop it by namespace and name, and its selector matches no Sandbox. The
// install manifests create it (deploy/boxe/schema-sentinel.yaml, written
// from SchemaSentinel by `make generate`).
const (
	SchemaSentinelNamespace = "boxe-system"
	SchemaSentinelName      = "boxe-schema-sentinel"
	// SchemaSentinelHost is the only host it names, a reserved name
	// (RFC 2606) that resolves nowhere.
	SchemaSentinelHost = "sentinel.invalid"
	// SchemaSentinelLabel is the key of its selector, which requires the
	// key both to exist and not to exist.
	SchemaSentinelLabel = "boxe.samueltorres.github.io/schema-sentinel"
)

// WideningFields are the fields of the EgressPolicy spec whose absence
// allows more, in the path syntax of the schema golden test
// (TestSchemaRevision: "[]" is every item of a list). SchemaSentinel sets
// each of them, and a LIST is trusted only when each is intact in its
// sentinel. A field added here needs a SchemaRevision bump and a value in
// SchemaSentinel.
var WideningFields = []string{
	"spec.sandboxSelector.matchExpressions",
	"spec.sandboxSelector.matchLabels",
	"spec.rules[].http.routes",
	"spec.rules[].http.routes[].paths",
	"spec.rules[].https.routes",
	"spec.rules[].https.routes[].paths",
	"spec.rules[].http.credential",
	"spec.rules[].https.credential",
	"spec.rules[].https.credential.awsSigV4",
	"spec.rules[].https.credential.sandboxToken",
}

// SchemaSentinel is the schema sentinel as the install manifests write it.
//
// Its rules are append-only: a gateway checks the fields it knows at the
// positions it knows (an older gateway under a newer sentinel still passes),
// so a later revision adds rules, or fields to existing values, and never
// reorders or changes what is here. A field that is a new kind of an
// existing union (a new credential kind) goes in a new rule.
func SchemaSentinel() *EgressPolicy {
	route := []Route{{Methods: []Method{"GET"}, Paths: []string{"/boxe-schema-sentinel"}, CaseInsensitive: true}}
	cred := func() *Credential {
		return &Credential{Header: &HeaderCredential{
			Name: "x-boxe-schema-sentinel", Prefix: "Sentinel ",
			SecretRef: SecretKeyRef{Name: SchemaSentinelName, Key: "never-read"},
		}}
	}
	return &EgressPolicy{
		TypeMeta: metav1.TypeMeta{APIVersion: GroupVersion.String(), Kind: "EgressPolicy"},
		ObjectMeta: metav1.ObjectMeta{
			Namespace: SchemaSentinelNamespace, Name: SchemaSentinelName,
			Labels: map[string]string{"app.kubernetes.io/part-of": "boxe", "app.kubernetes.io/component": "schema-sentinel"},
			Annotations: map[string]string{
				"boxe.samueltorres.github.io/description": "boxe's EgressPolicy schema sentinel (D80), not a policy: it selects no Sandbox. " +
					"boxe-egress denies all egress while it is missing or pruned. Do not edit or delete it.",
			},
		},
		Spec: EgressPolicySpec{
			SandboxSelector: metav1.LabelSelector{
				MatchLabels: map[string]string{SchemaSentinelLabel: "never"},
				MatchExpressions: []metav1.LabelSelectorRequirement{
					{Key: SchemaSentinelLabel, Operator: metav1.LabelSelectorOpExists},
					{Key: SchemaSentinelLabel, Operator: metav1.LabelSelectorOpDoesNotExist},
				},
			},
			EnforcementMode: EnforcementModeEnforce,
			Rules: []EgressRule{
				{HTTP: &HTTPRule{
					Hosts: []HostPattern{SchemaSentinelHost}, Routes: route,
					Credential: cred(), AllowCleartextCredential: true,
				}},
				{HTTPS: &HTTPSRule{
					Hosts: []HostPattern{SchemaSentinelHost}, Routes: route,
					Credential: cred(),
				}},
				// Revision 4 (P3.4): awsSigV4, a new credential kind, so a
				// new rule (appended, never reordered).
				{HTTPS: &HTTPSRule{
					Hosts: []HostPattern{SchemaSentinelHost}, Routes: route,
					Credential: &Credential{AWSSigV4: &AWSSigV4Credential{
						RoleARN:  "arn:aws:iam::000000000000:role/boxe-schema-sentinel",
						Endpoint: &AWSEndpoint{Region: "sentinel", Service: "sentinel"},
					}},
				}},
				// Revision 5 (P4.6): sandboxToken, a new credential kind, so a
				// new rule (appended, never reordered).
				{HTTPS: &HTTPSRule{
					Hosts: []HostPattern{SchemaSentinelHost}, Routes: route,
					Credential: &Credential{SandboxToken: &SandboxTokenCredential{Audience: "boxe-schema-sentinel"}},
				}},
			},
		},
	}
}
