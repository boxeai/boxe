// Package credprovider is the Credential Provider contract,
// docs/dev/contracts/credential-provider.md: the pure checks every provider runs
// (who may call), the refusal statuses,
// the gateway's mapping of a refusal to an HTTP status, the Kubernetes
// Secrets provider that cmd/boxe-credprovider-k8s serves (k8s.boxe.dev,
// with its grant table, D91) and the AWS role provider that
// cmd/boxe-credprovider-aws serves (aws.boxe.dev).
package credprovider

import (
	"fmt"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/samueltorres/boxe/internal/spiffeid"
)

const (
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

// Refusal is a failed check: a gRPC code and a message safe to log. A
// message never holds a secret value.
type Refusal struct {
	Code codes.Code
	Msg  string
}

func (r *Refusal) Error() string { return r.Code.String() + ": " + r.Msg }

// Refuse builds a refusal with code.
func Refuse(code codes.Code, format string, args ...any) *Refusal {
	return &Refusal{Code: code, Msg: fmt.Sprintf(format, args...)}
}

// Status returns the refusal as a gRPC status error.
func (r *Refusal) Status() error { return status.Error(r.Code, r.Msg) }

// checkAWSValue refuses an AWS secret access key or session token the gateway
// could not sign with: empty, or holding a control character or a byte
// outside printable ASCII.
func checkAWSValue(v []byte) error {
	if len(v) == 0 {
		return fmt.Errorf("value is empty")
	}
	for _, b := range v {
		if b < 0x20 || b > 0x7e {
			return fmt.Errorf("value contains a control character or a byte outside printable ASCII")
		}
	}
	return nil
}

// HTTPStatus is what the gateway answers the Guest when a provider call
// fails with err, as Agent Substrate maps it: 403 for NOT_FOUND and
// PERMISSION_DENIED (retrying cannot succeed), 503 for UNAVAILABLE and
// DEADLINE_EXCEEDED (retryable, including transport failures and the
// gateway's own deadline), 403 for every other code. It never returns a
// success status: the request is not forwarded either way.
func HTTPStatus(err error) int {
	switch status.Code(err) {
	case codes.Unavailable, codes.DeadlineExceeded:
		return 503
	default:
		return 403
	}
}
