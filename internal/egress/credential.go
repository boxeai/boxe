package egress

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	credproviderv1 "github.com/samueltorres/boxe/api/proto/boxe/credprovider/v1"
	"github.com/samueltorres/boxe/internal/credprovider"
	"github.com/samueltorres/boxe/internal/policy"
)

// InnerExtprocTimeout is the message_timeout (and gRPC timeout) of the
// ext_proc on the inner listeners, in mitm_listener.yaml; TestListenerTimeouts
// holds the file to it.
const InnerExtprocTimeout = 5 * time.Second

// CredentialMargin is how much sooner than InnerExtprocTimeout a credential
// fetch must give up, so the gateway, not Envoy, answers the Guest (D53).
const CredentialMargin = 500 * time.Millisecond

// CredentialTimeout bounds one FetchCredential call (P2.4, decision D53).
// It sits inside the inner ext_proc's message timeout, and above the k8s
// provider's own 3 s bound on its Secret read, so a slow API server is
// reported by the provider as DEPENDENCY_TIMEOUT.
const CredentialTimeout = InnerExtprocTimeout - 1*time.Second

// CheckCredentialTimeout refuses a credential deadline that is not positive
// or not at least CredentialMargin below InnerExtprocTimeout.
func CheckCredentialTimeout(d time.Duration) error {
	if d <= 0 || d > InnerExtprocTimeout-CredentialMargin {
		return fmt.Errorf("credential timeout %s must be positive and at most %s (the inner ext_proc's %s message timeout less %s)",
			d, InnerExtprocTimeout-CredentialMargin, InnerExtprocTimeout, CredentialMargin)
	}
	return nil
}

// MaxRequestHeaderBytes is Envoy's request header limit on the inner
// listeners (max_request_headers_kb, default 60 KiB, counted as the sum of
// names and values). A request whose headers would pass it once the
// credential is written is refused instead (D13).
const MaxRequestHeaderBytes = 60 * 1024

// Credentials turns a rule's secret reference and the Sandbox's SPIFFE ID
// into a credential value. Each reference kind goes to its own provider
// (D15): Secret keys to boxe-credprovider-k8s (Fetch), AWS roles and static
// AWS keys to boxe-credprovider-aws (FetchAWS, P3.4, D34). A refusal
// is a gRPC status as docs/contracts/credential-provider.md describes, read
// with credprovider.HTTPStatus and credprovider.Reason. A value is never
// cached (D12): each injected request is one call, so a rotated, deleted or
// unlabelled Secret takes effect on the next request.
type Credentials interface {
	Fetch(ctx context.Context, ref policy.SecretRef, sandboxSPIFFEID string) ([]byte, error)
	// FetchAWS returns AWS credentials for the Sandbox. The gateway may
	// cache role credentials (AWSCache); the provider's answer is never
	// logged.
	FetchAWS(ctx context.Context, r AWSRequest) (AWSCredentials, error)
}

// ProviderCredentials calls boxe-credprovider-k8s and boxe-credprovider-aws
// over gRPC. A nil client refuses its kind with 503 (PROVIDER_NOT_CONFIGURED).
type ProviderCredentials struct {
	SecretKeys credproviderv1.CredentialProviderServiceClient
	// Timeout bounds each FetchCredential call (default CredentialTimeout).
	Timeout time.Duration
	// AWS is boxe-credprovider-aws.
	AWS credproviderv1.CredentialProviderServiceClient
	// AWSTimeout bounds each FetchAWSCredentials call (default
	// AWSCredentialTimeout).
	AWSTimeout time.Duration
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
	// failureMethodRefused: TRACE or CONNECT on a rule with a credential
	// (D59).
	failureMethodRefused = "METHOD_REFUSED"
)

// credentialMethodRefused reports whether a credential is never applied to
// a request with this method (D59): TRACE, which a reflecting upstream
// answers with the request's headers, and CONNECT. Shared by every
// credential type.
// DECISION(P3.4): implemented here until phase 2's D59 change lands on main;
// the failure name METHOD_REFUSED is provisional.
func credentialMethodRefused(method string) bool {
	return method == "TRACE" || method == "CONNECT"
}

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
	// Latency is the duration of each provider call, by the status the
	// gateway answers with: ok, 403 or 503 (D57: with no cache, this is
	// the cost every injected request pays).
	Latency *prometheus.HistogramVec
}

// NewCredentialMetrics registers boxe_credential_fetches_total and
// boxe_credential_fetch_duration_seconds with reg.
func NewCredentialMetrics(reg prometheus.Registerer) *CredentialMetrics {
	m := &CredentialMetrics{
		Fetches: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "boxe_credential_fetches_total",
			Help: "Credential Provider calls by the Egress Gateway, by result: ok, the provider's FailureReason (CALLER_NOT_EGRESS_GATEWAY is a deployment fault), PROVIDER_ERROR or PROVIDER_NOT_CONFIGURED; and requests refused before a call (HEADER_REPEATED) or after one (HEADER_TOO_LARGE).",
		}, []string{"result"}),
		Latency: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "boxe_credential_fetch_duration_seconds",
			Help:    "Duration of Credential Provider calls by the Egress Gateway, by outcome: ok, 403 (refused) or 503 (unavailable).",
			Buckets: []float64{.001, .0025, .005, .01, .025, .05, .1, .25, .5, 1, 2, 4},
		}, []string{"outcome"}),
	}
	reg.MustRegister(m.Fetches, m.Latency)
	return m
}

func (m *CredentialMetrics) count(result string) {
	if m != nil {
		m.Fetches.WithLabelValues(result).Inc()
	}
}

func (m *CredentialMetrics) observe(outcome string, d time.Duration) {
	if m != nil {
		m.Latency.WithLabelValues(outcome).Observe(d.Seconds())
	}
}

func grpcCode(err error) codes.Code { return status.Code(err) }
