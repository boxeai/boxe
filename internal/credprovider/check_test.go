package credprovider

import (
	"errors"
	"testing"

	"google.golang.org/grpc/codes"
)

func TestSandboxNamespace(t *testing.T) {
	for raw, want := range map[string]string{
		"spiffe://boxe.local/ns/research/sandbox/alice": "research",
	} {
		if got, err := SandboxNamespace("boxe.local", raw); err != nil || got != want {
			t.Errorf("SandboxNamespace(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
	for _, raw := range []string{
		"",
		"spiffe://other.domain/ns/research/sandbox/alice",              // other trust domain
		"spiffe://boxe.local/ns/boxe-system/sa/boxe-egress",            // a component, not a Sandbox
		"spiffe://boxe.local/ns/research/sandbox",                      // no name
		"spiffe://boxe.local/ns/research/sandbox/alice/extra",          // too long
		"spiffe://boxe.local/team/research/sandbox/alice",              // not /ns/
		"spiffe://boxe.local/ns/Research/sandbox/alice",                // not a DNS-1123 label
		"spiffe://boxe.local/ns/research/sandbox/Alice_",               // not a DNS-1123 subdomain
		"spiffe://boxe.local/ns/research/sandbox/alice?x=1",            // query
		"https://boxe.local/ns/research/sandbox/alice",                 // not SPIFFE
		"spiffe://boxe.local/ns/../sandbox/alice",                      // dot segment
		"spiffe://boxe.local/ns/research/sandboxes/alice",              // unknown kind
		"spiffe://boxe.local//ns/research/sandbox/alice",               // empty segment
		"spiffe://boxe.local/ns/research/sandbox/alice/",               // trailing slash
		"spiffe://boxe.local:8443/ns/research/sandbox/alice",           // port
		"spiffe://user@boxe.local/ns/research/sandbox/alice",           // userinfo
		"spiffe://boxe.local/ns/research/direct/coding-dcxp8",          // no claim: no identity
		"spiffe://boxe.local/ns/research/sandbox/" + string([]byte{0}), // control
	} {
		if got, err := SandboxNamespace("boxe.local", raw); err == nil {
			t.Errorf("SandboxNamespace(%q) = %q, want error", raw, got)
		}
	}
}

func TestHTTPStatus(t *testing.T) {
	// As Agent Substrate: UNAVAILABLE and DEADLINE_EXCEEDED are retryable
	// (503), every other code is 403.
	for code, want := range map[codes.Code]int{
		codes.NotFound:           403,
		codes.PermissionDenied:   403,
		codes.InvalidArgument:    403,
		codes.FailedPrecondition: 403,
		codes.Unauthenticated:    403,
		codes.Internal:           403,
		codes.Unknown:            403,
		codes.Unavailable:        503,
		codes.DeadlineExceeded:   503,
	} {
		if got := HTTPStatus(Refuse(code, "x").Status()); got != want {
			t.Errorf("%s: HTTPStatus = %d, want %d", code, got, want)
		}
	}
	if got := HTTPStatus(errors.New("not a status")); got != 403 {
		t.Errorf("a non-status error: %d, want 403", got)
	}
}
