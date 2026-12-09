package sandboxcli

import (
	"context"
	"fmt"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// The entry points other front ends use (boxectl console), so
// they create, delete and summarise Sandboxes with the code the CLI uses.

// Site is what the summary knows about the install (ReadSite).
type Site = site

// Resources the console watches.
// SandboxGVR is agent-sandbox's Sandbox; the boxe Sandbox is BoxeSandboxGVR.
var (
	TemplateGVR = templateGVR
	PoolGVR     = poolGVR
	SandboxGVR  = sandboxGVR
	EgressGVR   = egressGVR
	IngressGVR  = ingressGVR
)

// OwnedByBoxe reports whether an object with these owner references is
// controlled by a boxe Sandbox, which then speaks for it.
func OwnedByBoxe(refs []metav1.OwnerReference) bool { return ownedByBoxe(refs) }

// AnnotationCreator is the creator stamp a claim or boxe Sandbox carries.
const AnnotationCreator = annotationCreator

// Get summarises one boxe Sandbox, as boxectl sandbox get does: its status,
// as boxe-controller reported it. Errors keep the API server's status.
func (c *Clients) Get(ctx context.Context, ns, name string, now time.Time) (Summary, error) {
	sb, err := c.getBoxe(ctx, ns, name)
	if err != nil {
		return Summary{}, &APIError{Err: err, Message: boxeErr(err, ns, name).Error()}
	}
	return SummaryOfSandbox(sb, now), nil
}

// DeleteSandbox deletes the boxe Sandbox of that name, as boxectl sandbox
// delete does. It does not wait for it to be gone.
func (c *Clients) DeleteSandbox(ctx context.Context, ns, name string) error {
	return c.deleteSandbox(ctx, ns, name)
}

// deleteSandbox deletes a boxe Sandbox in the foreground: it is gone only
// once the claim it owns is, so waiting for it waits for the claim, even
// for a user who may not read claims.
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
	// writing anything: a Claimed reason (ClassNotFound,
	// ClassNotAccepted, ImageNotAllowed, ResourcesNotAllowed,
	// EnvNotAllowed), or Invalid. Field names the request field at fault.
	Reason, Field string
}

func (e *APIError) Error() string { return e.Message }
func (e *APIError) Unwrap() error { return e.Err }
