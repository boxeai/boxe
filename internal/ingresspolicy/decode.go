package ingresspolicy

import (
	"fmt"

	"k8s.io/apimachinery/pkg/runtime"

	"github.com/samueltorres/boxe/api/v1alpha1"
)

// Decode converts an IngressPolicy as served (unstructured) to this build's
// type strictly: a field this build does not know, or a value of the wrong
// type, is an error rather than dropped. The Ingress Gateway refuses a
// policy that does not decode (internal/ingress.ConvertPolicy).
func Decode(obj map[string]any) (*v1alpha1.IngressPolicy, error) {
	p := &v1alpha1.IngressPolicy{}
	if err := runtime.DefaultUnstructuredConverter.FromUnstructuredWithValidation(obj, p, true); err != nil {
		return nil, fmt.Errorf("does not convert to this build's IngressPolicy: %w", err)
	}
	return p, nil
}

// Check is the gateway's whole verdict on one IngressPolicy as served:
// nil when Decode and Validate both pass and the policy is in force, else
// why it allows nothing. boxe-controller writes it as the Accepted
// condition (P5.6), so the condition is the gateway's own validation, never
// a copy of it.
func Check(obj map[string]any) error {
	p, err := Decode(obj)
	if err != nil {
		return err
	}
	return Validate(p)
}
