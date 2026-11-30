package sandboxcli

import (
	"context"
	"fmt"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// The entry points other front ends use (boxectl console, ADR 0007), so
// they create, delete and summarise Sandboxes with the code the CLI uses.

// Site is what the summary knows about the install (ReadSite).
type Site = site

// Resources boxectl sandbox reads and writes, for callers that watch them.
// SandboxGVR is agent-sandbox's Sandbox; the boxe Sandbox is BoxeSandboxGVR.
var (
	ClaimGVR    = claimGVR
	TemplateGVR = templateGVR
	PoolGVR     = poolGVR
	SandboxGVR  = sandboxGVR
	EgressGVR   = egressGVR
	IngressGVR  = ingressGVR
)

// OwnedByBoxe reports whether a claim with these owner references is
// controlled by a boxe Sandbox, which then speaks for it.
func OwnedByBoxe(refs []metav1.OwnerReference) bool { return ownedByBoxe(refs) }

// AnnotationCreator is the creator stamp a claim or boxe Sandbox carries.
const AnnotationCreator = annotationCreator

// Get summarises one Sandbox, as boxectl sandbox get does: the boxe Sandbox
// of that name, as boxe-controller reported it, or else a SandboxClaim
// written directly. Errors keep the API server's status.
func (c *Clients) Get(ctx context.Context, ns, name string, st Site, now time.Time) (Summary, error) {
	sb, err := c.getBoxe(ctx, ns, name)
	switch {
	case err == nil:
		return SummaryOfSandbox(sb, now), nil
	case !noBoxe(err):
		return Summary{}, &APIError{Err: err, Message: fmt.Sprintf("reading Sandbox %s/%s: %v", ns, name, shortErr(err))}
	}
	o, err := c.gather(ctx, ns, name)
	if err != nil {
		return Summary{}, &APIError{Err: err, Message: claimErr(err, ns, name).Error()}
	}
	return Summarize(o, st, now), nil
}

// CreateSandbox writes a boxe Sandbox for template as the user, as boxectl
// sandbox create does, and returns the warm pool the template resolves to.
// It does not wait for the Sandbox. Errors are written for a person.
func (c *Clients) CreateSandbox(ctx context.Context, ns, name, template string) (string, error) {
	return c.createSandbox(ctx, ns, name, template)
}

func (c *Clients) createSandbox(ctx context.Context, ns, name, template string) (string, error) {
	// The same check boxe-controller makes before it claims, so a typo
	// fails here, with the reason, rather than as a Failed status.
	pool, err := resolvePool(ctx, c, ns, template)
	if err != nil {
		return "", err
	}
	// P8.1: a boxe Sandbox, never a claim. Only the template is set: no
	// labels, annotations (the creator stamp is the API server's) or pod
	// metadata, and the spec has no field for them.
	sb := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": BoxeSandboxGVR.GroupVersion().String(),
		"kind":       KindBoxeSandbox,
		"metadata":   map[string]any{"name": name, "namespace": ns},
		"spec":       map[string]any{"template": template},
	}}
	if _, err := c.Dynamic.Resource(BoxeSandboxGVR).Namespace(ns).Create(ctx, sb, metav1.CreateOptions{FieldManager: "boxectl"}); err != nil {
		return "", &APIError{Err: err, Message: refused(err, ns, name).Error()}
	}
	return pool, nil
}

// DeleteSandbox deletes the boxe Sandbox of that name, or else a SandboxClaim
// written directly, as boxectl sandbox delete does, and returns the kind it
// deleted. It does not wait for it to be gone.
func (c *Clients) DeleteSandbox(ctx context.Context, ns, name string) (string, error) {
	_, kind, err := c.deleteSandbox(ctx, ns, name)
	return kind, err
}

func (c *Clients) deleteSandbox(ctx context.Context, ns, name string) (schema.GroupVersionResource, string, error) {
	// A boxe Sandbox is deleted in the foreground: it is gone only once
	// the claim it owns is, so waiting for it waits for the claim, even
	// for a user who may not read claims.
	gvr, kind := BoxeSandboxGVR, KindBoxeSandbox
	fg := metav1.DeletePropagationForeground
	err := c.Dynamic.Resource(gvr).Namespace(ns).Delete(ctx, name, metav1.DeleteOptions{PropagationPolicy: &fg})
	if err != nil && noBoxe(err) {
		gvr, kind = claimGVR, KindClaim
		bg := metav1.DeletePropagationBackground
		err = c.Dynamic.Resource(gvr).Namespace(ns).Delete(ctx, name, metav1.DeleteOptions{PropagationPolicy: &bg})
	}
	if err != nil {
		if apierrors.IsNotFound(err) {
			return gvr, kind, &APIError{Err: err, Message: fmt.Sprintf("no Sandbox or SandboxClaim %q in namespace %s", name, ns)}
		}
		return gvr, kind, &APIError{Err: err, Message: fmt.Sprintf("deleting %s %s/%s: %v", kind, ns, name, shortErr(err))}
	}
	return gvr, kind, nil
}

// APIError is an API server refusal with a message for a person. Err keeps
// the API server's status, so callers can tell Forbidden from NotFound.
type APIError struct {
	Err     error
	Message string
}

func (e *APIError) Error() string { return e.Message }
func (e *APIError) Unwrap() error { return e.Err }
