// Package credprovider is the Credential Provider contract,
// docs/dev/contracts/credential-provider.md: the pure checks every provider runs
// (who may call, what a servable value looks like), the refusal statuses,
// the gateway's mapping of a refusal to an HTTP status, the Kubernetes
// Secrets provider that cmd/boxe-credprovider-k8s serves (k8s.boxe.dev,
// with its grant table, D91) and the AWS role provider that
// cmd/boxe-credprovider-aws serves (aws.boxe.dev).
package credprovider

import (
	"fmt"
	"strings"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"k8s.io/apimachinery/pkg/util/validation"

	credproviderv1 "github.com/samueltorres/boxe/api/proto/boxe/credprovider/v1"
	"github.com/samueltorres/boxe/internal/spiffeid"
)

const (
	// ErrorDomain is the google.rpc.ErrorInfo domain of every refusal.
	ErrorDomain = "credprovider.boxe.dev"

	// EnabledLabel, set to "true" on a Secret, offers it for injection. A
	// Secret without it is refused with SECRET_NOT_ENABLED even in a
	// namespace the grant table grants, so that neither writing an Egress
	// Policy nor an admin's grant by itself gives access to every Secret in
	// a namespace (D11, D91).
	EnabledLabel = "boxe.dev/credential"

	// MaxValueBytes is the longest value served.
	MaxValueBytes = 16384

	// GatewayServiceAccount and ServiceAccount name the caller and the k8s
	// provider in the install namespace (docs/dev/contracts/component-certificate.md).
	GatewayServiceAccount = "boxe-egress"
	ServiceAccount        = "boxe-credprovider-k8s"

	// AWSServiceAccount names the aws provider in the install namespace. It
	// is also one of the two identities boxe-identity lets mint Sandbox
	// Tokens (docs/dev/contracts/sandbox-token.md).
	AWSServiceAccount = "boxe-credprovider-aws"
)

// GatewayID is the only SPIFFE ID a provider answers.
func GatewayID(trustDomain, installNamespace string) (spiffeid.ID, error) {
	return spiffeid.Component(trustDomain, installNamespace, GatewayServiceAccount)
}

// ServerID is the SPIFFE ID the gateway must see on boxe-credprovider-k8s.
func ServerID(trustDomain, installNamespace string) (spiffeid.ID, error) {
	return spiffeid.Component(trustDomain, installNamespace, ServiceAccount)
}

// AWSServerID is the SPIFFE ID the gateway must see on boxe-credprovider-aws.
func AWSServerID(trustDomain, installNamespace string) (spiffeid.ID, error) {
	return spiffeid.Component(trustDomain, installNamespace, AWSServiceAccount)
}

// SandboxNamespace returns the namespace of a Sandbox SPIFFE ID in
// trustDomain: spiffe://<td>/ns/<ns>/sandbox/<claim> or
// spiffe://<td>/ns/<ns>/direct/<sandbox>. Component IDs and anything else
// are refused.
func SandboxNamespace(trustDomain, raw string) (string, error) {
	id, err := spiffeid.Parse(raw)
	if err != nil {
		return "", err
	}
	if id.TrustDomain != trustDomain {
		return "", fmt.Errorf("trust domain %q, want %q", id.TrustDomain, trustDomain)
	}
	seg := strings.Split(strings.TrimPrefix(id.Path, "/"), "/")
	if len(seg) != 4 || seg[0] != "ns" || (seg[2] != "sandbox" && seg[2] != "direct") {
		return "", fmt.Errorf("path %q is not /ns/<namespace>/sandbox/<name> or /ns/<namespace>/direct/<name>", id.Path)
	}
	if len(validation.IsDNS1123Label(seg[1])) != 0 {
		return "", fmt.Errorf("namespace %q is not a DNS-1123 label", seg[1])
	}
	if len(validation.IsDNS1123Subdomain(seg[3])) != 0 {
		return "", fmt.Errorf("name %q is not a DNS-1123 subdomain", seg[3])
	}
	return seg[1], nil
}

// SandboxIDName returns the namespace, the kind ("sandbox" for a Claimed
// Sandbox, "direct" for a Direct one) and the last segment (claim name or
// Sandbox name) of a Sandbox SPIFFE ID, after SandboxNamespace's checks.
func SandboxIDName(trustDomain, raw string) (ns, kind, name string, err error) {
	if ns, err = SandboxNamespace(trustDomain, raw); err != nil {
		return "", "", "", err
	}
	id, _ := spiffeid.Parse(raw)
	seg := strings.Split(strings.TrimPrefix(id.Path, "/"), "/")
	return ns, seg[2], seg[3], nil
}

// Refusal is a failed check: a gRPC code, a FailureReason and a message safe
// to log. A message never holds a secret value.
type Refusal struct {
	Code   codes.Code
	Reason credproviderv1.FailureReason
	Msg    string
}

func (r *Refusal) Error() string { return r.Code.String() + "/" + r.Reason.String() + ": " + r.Msg }

// reasonCode is the contract's code for each reason.
var reasonCode = map[credproviderv1.FailureReason]codes.Code{
	credproviderv1.FailureReason_CALLER_NOT_EGRESS_GATEWAY: codes.Unauthenticated,
	credproviderv1.FailureReason_REQUEST_INVALID:           codes.InvalidArgument,
	credproviderv1.FailureReason_SANDBOX_ID_INVALID:        codes.InvalidArgument,
	credproviderv1.FailureReason_REFERENCE_UNSUPPORTED:     codes.InvalidArgument,
	credproviderv1.FailureReason_NAMESPACE_NOT_GRANTED:     codes.PermissionDenied,
	credproviderv1.FailureReason_SECRET_NOT_ENABLED:        codes.PermissionDenied,
	credproviderv1.FailureReason_SECRET_NOT_FOUND:          codes.NotFound,
	credproviderv1.FailureReason_KEY_NOT_FOUND:             codes.NotFound,
	credproviderv1.FailureReason_VALUE_EMPTY:               codes.FailedPrecondition,
	credproviderv1.FailureReason_VALUE_INVALID:             codes.FailedPrecondition,
	credproviderv1.FailureReason_VALUE_TOO_LARGE:           codes.FailedPrecondition,
	credproviderv1.FailureReason_DEPENDENCY_UNAVAILABLE:    codes.Unavailable,
	credproviderv1.FailureReason_DEPENDENCY_TIMEOUT:        codes.DeadlineExceeded,
	credproviderv1.FailureReason_SANDBOX_MISMATCH:          codes.PermissionDenied,
	credproviderv1.FailureReason_SANDBOX_NOT_ELIGIBLE:      codes.FailedPrecondition,
	credproviderv1.FailureReason_SESSION_NAME_INVALID:      codes.FailedPrecondition,
	credproviderv1.FailureReason_ROLE_DENIED:               codes.PermissionDenied,
}

// Refuse builds the refusal for reason with the contract's code.
func Refuse(reason credproviderv1.FailureReason, format string, args ...any) *Refusal {
	code, ok := reasonCode[reason]
	if !ok {
		code = codes.Internal
	}
	return &Refusal{Code: code, Reason: reason, Msg: fmt.Sprintf(format, args...)}
}

// Status returns the refusal as the contract's gRPC status: the code, the
// message and exactly one ErrorInfo whose metadata is exactly the request's
// credential URI (empty when it had none) and nothing else. The URI names
// the credential, never its value.
func (r *Refusal) Status(uri string) error {
	return r.status(map[string]string{"uri": uri})
}

func (r *Refusal) status(md map[string]string) error {
	st := status.New(r.Code, r.Msg)
	withInfo, err := st.WithDetails(&errdetails.ErrorInfo{
		Domain:   ErrorDomain,
		Reason:   r.Reason.String(),
		Metadata: md,
	})
	if err != nil {
		return st.Err()
	}
	return withInfo.Err()
}

// CheckValue decides whether v may be served: non-empty, at most
// MaxValueBytes, printable ASCII only (no control character of any kind, so
// no tab and no trailing newline, and nothing above 0x7E), and no leading or
// trailing space, which an HTTP header would silently trim. The refusal says
// what is wrong, never where or with which byte.
func CheckValue(v []byte) *Refusal {
	switch {
	case len(v) == 0:
		return Refuse(credproviderv1.FailureReason_VALUE_EMPTY, "value is empty")
	case len(v) > MaxValueBytes:
		return Refuse(credproviderv1.FailureReason_VALUE_TOO_LARGE, "value is longer than %d bytes", MaxValueBytes)
	}
	for _, b := range v {
		if b < 0x20 || b > 0x7e {
			return Refuse(credproviderv1.FailureReason_VALUE_INVALID, "value contains a control character or a byte outside printable ASCII")
		}
	}
	if v[0] == ' ' || v[len(v)-1] == ' ' {
		return Refuse(credproviderv1.FailureReason_VALUE_INVALID, "value has leading or trailing space")
	}
	return nil
}

// HTTPStatus is what the gateway answers the Guest when a provider call
// fails with err: 403 when the reference cannot be served for this Sandbox
// (INVALID_ARGUMENT, PERMISSION_DENIED, NOT_FOUND, FAILED_PRECONDITION), 503
// for everything else (UNAVAILABLE, DEADLINE_EXCEEDED, UNAUTHENTICATED,
// transport failures, unknown codes). It never returns a success status: the
// request is not forwarded either way.
func HTTPStatus(err error) int {
	switch status.Code(err) {
	case codes.InvalidArgument, codes.PermissionDenied, codes.NotFound, codes.FailedPrecondition:
		return 403
	default:
		return 503
	}
}

// Reason returns the FailureReason in err's ErrorInfo, or
// FAILURE_REASON_UNSPECIFIED when err carries none from this domain or one
// this build does not know.
func Reason(err error) credproviderv1.FailureReason {
	st, ok := status.FromError(err)
	if !ok {
		return credproviderv1.FailureReason_FAILURE_REASON_UNSPECIFIED
	}
	for _, d := range st.Details() {
		if info, ok := d.(*errdetails.ErrorInfo); ok && info.Domain == ErrorDomain {
			if v, ok := credproviderv1.FailureReason_value[info.Reason]; ok {
				return credproviderv1.FailureReason(v)
			}
		}
	}
	return credproviderv1.FailureReason_FAILURE_REASON_UNSPECIFIED
}
