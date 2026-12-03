package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// The IngressPolicy schema sentinel (P5.6), the IngressPolicy counterpart
// of SchemaSentinel (D80): one IngressPolicy that sets every field of the
// IngressPolicy spec to fixed values. An API server decoding IngressPolicies
// under an older or stripped schema prunes fields from it in the same LIST
// response as from every other policy, so a LIST whose sentinel is intact
// was decoded under a schema that knows every field this build knows.
//
// boxe-controller writes IngressPolicy status only from such a LIST (D81
// applied to IngressPolicy): a status write stores the whole object as the
// API server decodes it, so a write from a pruned copy, or under a pruned
// schema, would store the policy pruned for good. Pruning
// spec.sandboxSelector's or a sandboxes selector's matchLabels or
// matchExpressions selects more Sandboxes, so IngressPolicy has widening
// fields.
//
// DECISION(P5.6): unlike the EgressPolicy sentinel, which sets only the
// widening fields, this one sets every field (IngressSentinelFields is the
// whole spec schema, TestIngressSentinelFields). Pruning a field that is not
// widening (emails, say) only narrows a policy, but a status write would
// still store it pruned, destroying what was written; with every field
// checked the controller never makes that write either.
//
// It is never a policy: it lives in boxe-system, where no Sandbox runs, and
// its selector requires one key both to exist and not to exist, so it
// selects no Sandbox. Its sandboxes selector matches no Sandbox either. The
// install manifests create it (deploy/charts/boxe/templates/ingress-schema-sentinel.yaml,
// written from IngressSchemaSentinel by `make generate`). The Ingress
// Gateway decides only from a LIST holding it intact (P5.7).
const (
	IngressSchemaSentinelNamespace = SchemaSentinelNamespace
	IngressSchemaSentinelName      = SchemaSentinelName
	// IngressSchemaSentinelLabel is the key of its selectors. IngressPolicy
	// selects only on boxe.dev/ labels.
	IngressSchemaSentinelLabel = "boxe.dev/schema-sentinel"
	// IngressPolicyCRDName is the name of the IngressPolicy CRD.
	IngressPolicyCRDName = "ingresspolicies." + "boxe.samueltorres.github.io"
)

// IngressSentinelFields are every field of the IngressPolicy spec, in the
// path syntax of WideningFields. IngressSchemaSentinel sets each of them,
// and boxe-controller trusts an IngressPolicy LIST only when each is intact
// in its sentinel. TestIngressSentinelFields holds the list to the CRD: a
// field added to the API must be added here and to the sentinel.
var IngressSentinelFields = []string{
	"spec.rules",
	"spec.rules[].from",
	"spec.rules[].from[].creator",
	"spec.rules[].from[].emails",
	"spec.rules[].from[].groups",
	"spec.rules[].from[].sandboxes",
	"spec.rules[].from[].sandboxes.matchExpressions",
	"spec.rules[].from[].sandboxes.matchExpressions[].key",
	"spec.rules[].from[].sandboxes.matchExpressions[].operator",
	"spec.rules[].from[].sandboxes.matchExpressions[].values",
	"spec.rules[].from[].sandboxes.matchLabels",
	"spec.rules[].from[].spiffeIDs",
	"spec.rules[].ports",
	"spec.sandboxSelector",
	"spec.sandboxSelector.matchExpressions",
	"spec.sandboxSelector.matchExpressions[].key",
	"spec.sandboxSelector.matchExpressions[].operator",
	"spec.sandboxSelector.matchExpressions[].values",
	"spec.sandboxSelector.matchLabels",
}

// IngressSchemaCanaryNodes are the preserved object nodes of the
// IngressPolicy spec where IngressSchemaSentinel's canary
// (SchemaCanaryField, D82) is set: every object node of the spec schema
// (TestIngressCRDNonPruning holds the list to the CRD).
var IngressSchemaCanaryNodes = []string{
	"spec",
	"spec.sandboxSelector",
	"spec.sandboxSelector.matchExpressions[]",
	"spec.rules[]",
	"spec.rules[].from[]",
	"spec.rules[].from[].creator",
	"spec.rules[].from[].sandboxes",
	"spec.rules[].from[].sandboxes.matchExpressions[]",
}

// IngressSchemaSentinel is the IngressPolicy schema sentinel as the install
// manifests write it. As SchemaSentinel, its rules and from entries are
// append-only: an older controller checks the positions it knows. The
// canaries are not in the typed object: policyschema.Ingress.Sentinel adds
// them, and the install manifest is written from it.
func IngressSchemaSentinel() *IngressPolicy {
	sel := func() *SandboxLabelSelector {
		return &SandboxLabelSelector{
			MatchLabels: map[string]string{IngressSchemaSentinelLabel: "never"},
			MatchExpressions: []SandboxSelectorRequirement{
				{Key: IngressSchemaSentinelLabel, Operator: metav1.LabelSelectorOpExists},
				{Key: IngressSchemaSentinelLabel, Operator: metav1.LabelSelectorOpDoesNotExist},
				{Key: IngressSchemaSentinelLabel, Operator: metav1.LabelSelectorOpIn, Values: []string{"never"}},
			},
		}
	}
	return &IngressPolicy{
		TypeMeta: metav1.TypeMeta{APIVersion: GroupVersion.String(), Kind: "IngressPolicy"},
		ObjectMeta: metav1.ObjectMeta{
			Namespace: IngressSchemaSentinelNamespace, Name: IngressSchemaSentinelName,
			Labels: map[string]string{"app.kubernetes.io/part-of": "boxe", "app.kubernetes.io/component": "schema-sentinel"},
			Annotations: map[string]string{
				"boxe.samueltorres.github.io/description": "boxe's IngressPolicy schema sentinel (P5.6), not a policy: it selects no Sandbox. " +
					"While it is missing or pruned boxe-ingress refuses every request and boxe-controller writes no IngressPolicy status. Do not edit or delete it.",
			},
		},
		Spec: IngressPolicySpec{
			SandboxSelector: *sel(),
			Rules: []IngressRule{{
				Ports: []Port{1},
				From: []CallerSelector{
					{Creator: &CreatorSelector{}},
					{Groups: []Group{"boxe-schema-sentinel"}},
					{Emails: []Email{"boxe-schema-sentinel@sentinel.invalid"}},
					{SPIFFEIDs: []ComponentSPIFFEID{"spiffe://sentinel.invalid/ns/boxe-system/sa/boxe-schema-sentinel"}},
					{Sandboxes: sel()},
				},
			}},
		},
	}
}
