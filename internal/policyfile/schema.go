package policyfile

import (
	"context"
	"fmt"
	"sync"

	"k8s.io/apiextensions-apiserver/pkg/apis/apiextensions"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	structuralschema "k8s.io/apiextensions-apiserver/pkg/apiserver/schema"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/schema/cel"
	structurallisttype "k8s.io/apiextensions-apiserver/pkg/apiserver/schema/listtype"
	"k8s.io/apiextensions-apiserver/pkg/apiserver/schema/pruning"
	apiservervalidation "k8s.io/apiextensions-apiserver/pkg/apiserver/validation"
	apivalidation "k8s.io/apimachinery/pkg/api/validation"
	"k8s.io/apimachinery/pkg/util/validation/field"
	celconfig "k8s.io/apiserver/pkg/apis/cel"
	"sigs.k8s.io/yaml"

	"github.com/boxeai/boxe/api/v1alpha1"
	crd "github.com/boxeai/boxe/deploy/charts/boxe/crds"
)

// FieldError is one thing the API server would refuse a manifest for.
type FieldError struct {
	// Field is the path of the offending field, such as
	// "spec.rules[0].https.hosts[1]", or empty.
	Field   string
	Message string
}

func (e FieldError) String() string {
	if e.Field == "" {
		return e.Message
	}
	return e.Field + ": " + e.Message
}

// checker holds the validators built from the embedded CRD's served version.
type checker struct {
	structural *structuralschema.Structural
	// strict is structural without its preserve markers: the schema as it
	// was before revision 7, which prunes, so that unknown fields are found and
	// reported. The API server keeps them since schema revision 7;
	// boxe refuses such a policy as Invalid.
	strict *structuralschema.Structural
	schema apiservervalidation.SchemaCreateValidator
	cel    *cel.Validator
}

var (
	egressChecker  = sync.OnceValues(func() (*checker, error) { return newChecker(crd.EgressPolicies) })
	ingressChecker = sync.OnceValues(func() (*checker, error) { return newChecker(crd.IngressPolicies) })
)

// loadChecker returns the validators of kind's embedded CRD.
func loadChecker(kind string) (*checker, error) {
	if kind == IngressKind {
		return ingressChecker()
	}
	return egressChecker()
}

func newChecker(manifest []byte) (*checker, error) {
	var v1 apiextensionsv1.CustomResourceDefinition
	if err := yaml.UnmarshalStrict(manifest, &v1); err != nil {
		return nil, fmt.Errorf("embedded CRD: %w", err)
	}
	var internal apiextensions.CustomResourceDefinition
	if err := apiextensionsv1.Convert_v1_CustomResourceDefinition_To_apiextensions_CustomResourceDefinition(&v1, &internal, nil); err != nil {
		return nil, fmt.Errorf("embedded CRD: %w", err)
	}
	var props *apiextensions.JSONSchemaProps
	// The internal type hoists a schema shared by every version to
	// Spec.Validation.
	if internal.Spec.Validation != nil {
		props = internal.Spec.Validation.OpenAPIV3Schema
	}
	for _, v := range internal.Spec.Versions {
		if v.Name == v1alpha1.GroupVersion.Version && v.Schema != nil {
			props = v.Schema.OpenAPIV3Schema
		}
	}
	if props == nil {
		return nil, fmt.Errorf("embedded CRD has no schema for %s", v1alpha1.GroupVersion.Version)
	}
	s, err := structuralschema.NewStructural(props)
	if err != nil {
		return nil, fmt.Errorf("embedded CRD: %w", err)
	}
	validator, _, err := apiservervalidation.NewSchemaValidator(props)
	if err != nil {
		return nil, fmt.Errorf("embedded CRD: %w", err)
	}
	strict := s.DeepCopy()
	unpreserve(strict)
	return &checker{structural: s, strict: strict, schema: validator, cel: cel.NewValidator(s, true, celconfig.PerCallLimit)}, nil
}

// unpreserve clears x-kubernetes-preserve-unknown-fields in s and below.
func unpreserve(s *structuralschema.Structural) {
	s.XPreserveUnknownFields = false
	for k, p := range s.Properties {
		unpreserve(&p)
		s.Properties[k] = p
	}
	if s.Items != nil {
		unpreserve(s.Items)
	}
	if s.AdditionalProperties != nil && s.AdditionalProperties.Structural != nil {
		unpreserve(s.AdditionalProperties.Structural)
	}
}

// validate checks obj, an object of kind, as the API server checks a create,
// with the API server's own code: unknown fields (pruned from obj and
// reported: the API server accepts them, but the gateways and
// boxe-controller refuse the policy as Invalid), the name and namespace,
// the OpenAPI schema, x-kubernetes-validations (CEL) and list types. The CRD
// declares no defaults, so none are applied.
func validate(kind string, obj map[string]any) ([]FieldError, error) {
	c, err := loadChecker(kind)
	if err != nil {
		return nil, err
	}
	var out []FieldError
	for _, path := range pruning.PruneWithOptions(obj, c.strict, true, structuralschema.UnknownFieldPathOptions{TrackUnknownFieldPaths: true}) {
		out = append(out, FieldError{Field: path, Message: "unknown field: the API server keeps it, and boxe refuses the policy as Invalid"})
	}
	var errs field.ErrorList
	meta, _ := obj["metadata"].(map[string]any)
	name, _ := meta["name"].(string)
	ns, _ := meta["namespace"].(string)
	if name == "" {
		errs = append(errs, field.Required(field.NewPath("metadata", "name"), ""))
	}
	for _, msg := range apivalidation.NameIsDNSSubdomain(name, false) {
		if name != "" {
			errs = append(errs, field.Invalid(field.NewPath("metadata", "name"), name, msg))
		}
	}
	for _, msg := range apivalidation.ValidateNamespaceName(ns, false) {
		errs = append(errs, field.Invalid(field.NewPath("metadata", "namespace"), ns, msg))
	}
	errs = append(errs, apiservervalidation.ValidateCustomResource(nil, obj, c.schema)...)
	celErrs, _ := c.cel.Validate(context.Background(), nil, c.structural, obj, nil, celconfig.RuntimeCELCostBudget)
	errs = append(errs, celErrs...)
	errs = append(errs, structurallisttype.ValidateListSetsAndMaps(nil, c.structural, obj)...)

	for _, e := range errs {
		out = append(out, FieldError{Field: e.Field, Message: e.ErrorBody()})
	}
	return out, nil
}
