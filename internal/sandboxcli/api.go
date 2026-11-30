package sandboxcli

import (
	"context"
	"fmt"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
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
	// Reason is set when boxectl refused the request itself, before
	// writing anything: a Claimed reason of D122 (ClassNotFound,
	// ClassNotAccepted, ImageNotAllowed, ResourcesNotAllowed,
	// EnvNotAllowed), or Invalid. Field names the request field at fault.
	Reason, Field string
}

func (e *APIError) Error() string { return e.Message }
func (e *APIError) Unwrap() error { return e.Err }
