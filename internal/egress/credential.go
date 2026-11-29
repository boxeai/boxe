package egress

import (
	"context"
	"errors"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	credproviderv1 "github.com/samueltorres/boxe/api/proto/boxe/credprovider/v1"
	"github.com/samueltorres/boxe/internal/credprovider"
	"github.com/samueltorres/boxe/internal/policy"
)

// CredentialTimeout bounds one FetchCredential call (P2.4, decision D53).
// It sits inside the inner ext_proc's 5 s message timeout, and above the k8s
// provider's own 3 s bound on its Secret read, so a slow API server is
// reported by the provider as DEPENDENCY_TIMEOUT.
const CredentialTimeout = 4 * time.Second

// MaxRequestHeaderBytes is Envoy's request header limit on the inner
// listeners (max_request_headers_kb, default 60 KiB, counted as the sum of
// names and values). A request whose headers would pass it once the
// credential is written is refused instead (D13).
const MaxRequestHeaderBytes = 60 * 1024

// Credentials turns a rule's secret reference and the Sandbox's SPIFFE ID
// into a credential value. Each reference kind goes to its own provider
// (D15): today only Secret keys, served by boxe-credprovider-k8s. A refusal
// is a gRPC status as docs/contracts/credential-provider.md describes, read
// with credprovider.HTTPStatus and credprovider.Reason. A value is never
// cached (D12): each injected request is one call, so a rotated, deleted or
// unlabelled Secret takes effect on the next request.
type Credentials interface {
	Fetch(ctx context.Context, ref policy.SecretRef, sandboxSPIFFEID string) ([]byte, error)
}

// ProviderCredentials calls boxe-credprovider-k8s over gRPC.
type ProviderCredentials struct {
	SecretKeys credproviderv1.CredentialProviderServiceClient
	// Timeout bounds each call (default CredentialTimeout).
	Timeout time.Duration
}

// Fetch implements Credentials.
func (p *ProviderCredentials) Fetch(ctx context.Context, ref policy.SecretRef, sandboxSPIFFEID string) ([]byte, error) {
	if p == nil || p.SecretKeys == nil {
		return nil, errNoProvider
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = CredentialTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	resp, err := p.SecretKeys.FetchCredential(ctx, &credproviderv1.FetchCredentialRequest{
		Reference: &credproviderv1.CredentialReference{Kind: &credproviderv1.CredentialReference_SecretKey{
			SecretKey: &credproviderv1.SecretKeyReference{Namespace: ref.Namespace, Name: ref.Name, Key: ref.Key},
		}},
		SandboxSpiffeId: sandboxSPIFFEID,
	})
	if err != nil {
		return nil, err
	}
	return resp.GetValue(), nil
}

// errNoProvider: the gateway runs without a Credential Provider. Unavailable,
// so 503.
var errNoProvider = status.Error(codes.Unavailable, "no credential provider configured")

// Gateway-side credential failures, reported in credential.failure beside
// the providers' FailureReason names.
const (
	failureHeaderRepeated    = "HEADER_REPEATED"
	failureHeaderTooLarge    = "HEADER_TOO_LARGE"
	failureProviderError     = "PROVIDER_ERROR"
	failureProviderNotConfig = "PROVIDER_NOT_CONFIGURED"
)

// failureOf names a Fetch error for the decision event and the metric: the
// provider's FailureReason, or PROVIDER_ERROR when the error carries none
// (transport failures, the client's own deadline).
func failureOf(err error) string {
	if errors.Is(err, errNoProvider) {
		return failureProviderNotConfig
	}
	if r := credprovider.Reason(err); r != credproviderv1.FailureReason_FAILURE_REASON_UNSPECIFIED {
		return r.String()
	}
	return failureProviderError
}

// CredentialMetrics counts credential fetches by result: "ok", a provider
// FailureReason (so CALLER_NOT_EGRESS_GATEWAY, a deployment fault, has its
// own series, D14), or one of the gateway's own failures. Every value comes
// from a closed set.
type CredentialMetrics struct {
	Fetches *prometheus.CounterVec
}

// NewCredentialMetrics registers boxe_credential_fetches_total with reg.
func NewCredentialMetrics(reg prometheus.Registerer) *CredentialMetrics {
	m := &CredentialMetrics{Fetches: prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "boxe_credential_fetches_total",
		Help: "Credential Provider calls by the Egress Gateway, by result: ok, the provider's FailureReason (CALLER_NOT_EGRESS_GATEWAY is a deployment fault), PROVIDER_ERROR or PROVIDER_NOT_CONFIGURED; and requests refused before a call (HEADER_REPEATED) or after one (HEADER_TOO_LARGE).",
	}, []string{"result"})}
	reg.MustRegister(m.Fetches)
	return m
}

func (m *CredentialMetrics) count(result string) {
	if m != nil {
		m.Fetches.WithLabelValues(result).Inc()
	}
}

func grpcCode(err error) codes.Code { return status.Code(err) }
