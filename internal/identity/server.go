// Package identity is boxe-identity's gRPC IdentityService and OIDC issuer:
// it mints short-lived RS256 Sandbox Tokens (MintSandboxToken) for boxe-egress
// and boxe-credprovider-aws after verifying live Kubernetes Sandbox/Pod state,
// and serves the OIDC discovery document and JWKS over HTTPS.
package identity

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/metadata"

	identityv1 "github.com/boxeai/boxe/api/proto/boxe/identity/v1"
	"github.com/boxeai/boxe/internal/sandboxbinding"
	"github.com/boxeai/boxe/internal/spiffeid"
)

const (
	// ErrorDomain is the google.rpc.ErrorInfo domain of every refusal.
	ErrorDomain = "identity.boxe.dev"

	// apiTimeout bounds each GET, inside the caller's own deadline.
	apiTimeout = 5 * time.Second
)

// SandboxGVR is the agent-sandbox Sandbox resource read for each request.
var SandboxGVR = sandboxbinding.SandboxGVR

// Server implements boxe.identity.v1.IdentityService.
type Server struct {
	identityv1.UnimplementedIdentityServiceServer

	trustDomain    string
	pods           kubernetes.Interface
	sandboxes      metadata.Interface
	now            func() time.Time
	runtimeClasses []string

	// Sandbox Tokens (token.go); nil tokenKeys refuses every token.
	tokenMinters []spiffeid.ID
	issuer       string
	tokenKeys    TokenKeySource
}

// NewServer returns a server for the given trust domain and install
// namespace. pods and sandboxes must be direct API clients, not caches.
// runtimeClasses are the install's sandboxRuntimeClasses: a Sandbox pod on
// any other RuntimeClass is refused a token. At least one is required.
func NewServer(trustDomain, installNamespace string, pods kubernetes.Interface, sandboxes metadata.Interface, runtimeClasses []string) (*Server, error) {
	if len(runtimeClasses) == 0 {
		return nil, errors.New("no sandbox runtime classes: every Sandbox Token would be refused")
	}
	var minters []spiffeid.ID
	for _, sa := range TokenMinterServiceAccounts {
		id, err := spiffeid.Component(trustDomain, installNamespace, sa)
		if err != nil {
			return nil, err
		}
		minters = append(minters, id)
	}
	return &Server{
		trustDomain:    trustDomain,
		pods:           pods,
		sandboxes:      sandboxes,
		now:            time.Now,
		tokenMinters:   minters,
		runtimeClasses: slices.Clone(runtimeClasses),
	}, nil
}

// refusal is a failed check: a gRPC code, a FailureReason and a message safe
// to log.
type refusal struct {
	code   codes.Code
	reason identityv1.FailureReason
	msg    string
}

func refuse(code codes.Code, reason identityv1.FailureReason, format string, args ...any) *refusal {
	return &refusal{code: code, reason: reason, msg: fmt.Sprintf(format, args...)}
}

// statusWith returns the refusal as a gRPC status with exactly one ErrorInfo
// carrying metadata.
func (r *refusal) statusWith(metadata map[string]string) error {
	st := status.New(r.code, r.msg)
	withInfo, err := st.WithDetails(&errdetails.ErrorInfo{
		Domain:   ErrorDomain,
		Reason:   r.reason.String(),
		Metadata: metadata,
	})
	if err != nil {
		return st.Err()
	}
	return withInfo.Err()
}

// validUID accepts what the API server generates (a UUID) and the
// alphanumeric-and-dash UIDs some tools set: 1 to 128 such characters.
func validUID(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}
