package sandboxcli

import (
	"context"
	"fmt"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// deleteSandbox deletes a boxe Sandbox in the foreground so its owned Pod
// is gone before delete returns.
func (c *Clients) deleteSandbox(ctx context.Context, ns, name string) error {
	fg := metav1.DeletePropagationForeground
	err := c.Dynamic.Resource(BoxeSandboxGVR).Namespace(ns).Delete(ctx, name, metav1.DeleteOptions{PropagationPolicy: &fg})
	if err != nil {
		if noBoxe(err) {
			return &APIError{Err: err, Message: fmt.Sprintf("no Sandbox %q in namespace %s", name, ns)}
		}
		return &APIError{Err: err, Message: fmt.Sprintf("deleting Sandbox %s/%s: %v", ns, name, shortErr(err))}
	}
	return nil
}

// APIError is an API server refusal with a message for a person. Err keeps
// the API server's status, so callers can tell Forbidden from NotFound.
type APIError struct {
	Err     error
	Message string
	// Reason is set when boxectl refused the request itself, before
	// writing anything: a PodCreated reason (ClassNotFound,
	// ClassNotAccepted, ImageNotAllowed, ResourcesNotAllowed,
	// EnvNotAllowed), or Invalid. Field names the request field at fault.
	Reason, Field string
}

func (e *APIError) Error() string { return e.Message }
func (e *APIError) Unwrap() error { return e.Err }
