package egress

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	credproviderv1 "github.com/samueltorres/boxe/api/proto/boxe/credprovider/v1"
	"github.com/samueltorres/boxe/internal/credentialuri"
	"github.com/samueltorres/boxe/internal/credprovider"
)

// InnerExtprocTimeout is the message_timeout (and gRPC timeout) of the
// ext_proc on the inner listeners, in mitm_listener.yaml; TestListenerTimeouts
// holds the file to it.
const InnerExtprocTimeout = 5 * time.Second

// CredentialMargin is how much sooner than InnerExtprocTimeout a credential
// fetch must give up, so the gateway, not Envoy, answers the Guest (D53).
const CredentialMargin = 500 * time.Millisecond

// CredentialTimeout bounds one FetchSecret call (P2.4, decision D53).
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

// Credentials resolves a rule's credential URI, for the Sandbox's SPIFFE
// ID, into a credential: at the provider the URI's host names among the
// CredentialProviders. Fetch is FetchSecret, FetchAWS
// FetchAWSCredentials. A refusal is a gRPC status as
// docs/dev/contracts/credential-provider.md describes, read with
// credprovider.HTTPStatus and credprovider.Reason, or one of the gateway's
// own routing refusals (errRegistryNotLoaded, errProviderUnknown,
// errProviderRPC). A secret is
// never cached (D12): each injected request is one call, so a rotated,
// deleted or unlabelled Secret, or a revoked grant, takes effect on the
// next request.
type Credentials interface {
	Fetch(ctx context.Context, uri, sandboxSPIFFEID string) ([]byte, error)
	// FetchAWS returns AWS credentials for the Sandbox. The gateway may
	// cache those that expire (AWSCache); the provider's answer is never
	// logged.
	FetchAWS(ctx context.Context, r AWSRequest) (AWSCredentials, error)
}

// Provider is one registered Credential Provider, dialled and pinned to its
// SPIFFE ID (WatchProviders builds the client from its CredentialProvider).
type Provider struct {
	Name   string
	Client credproviderv1.CredentialProviderServiceClient
	// RPCs are the RPCs its CredentialProvider says it serves.
	RPCs []string
}

// ProviderCredentials calls the registered providers over gRPC.
type ProviderCredentials struct {
	// Registry is the live registry (WatchProviders). Until it is loaded
	// every call is refused as unavailable.
	Registry *ProviderRegistry
	// Timeout bounds each FetchSecret call (default CredentialTimeout).
	Timeout time.Duration
	// AWSTimeout bounds each FetchAWSCredentials call (default
	// AWSCredentialTimeout).
	AWSTimeout time.Duration
}

// The RPC names a CredentialProvider declares (credprovider.RPCFetchSecret
// and RPCFetchAWSCredentials).
const (
	rpcFetchSecret         = "FetchSecret"
	rpcFetchAWSCredentials = "FetchAWSCredentials"
)

// route is the provider a URI's host names, if it is registered and
// declares rpc. Nothing is routed until the registry is loaded. A URI the
// gateway cannot parse names no provider: the compiler refuses such a
// rule, so this is a guard.
func (p *ProviderCredentials) route(uri, rpc string) (*Provider, error) {
	if p == nil {
		return nil, errRegistryNotLoaded
	}
	pr, loaded := p.Registry.lookup(ProviderOf(uri))
	if !loaded {
		return nil, errRegistryNotLoaded
	}
	if ProviderOf(uri) == "" || pr == nil || pr.Client == nil {
		return nil, errProviderUnknown
	}
	if !slices.Contains(pr.RPCs, rpc) {
		return nil, errProviderRPC
	}
	return pr, nil
}

// ProviderOf is a credential URI's provider (its host), or "" when it does
// not parse.
func ProviderOf(uri string) string {
	u, err := credentialuri.Parse(uri)
	if err != nil {
		return ""
	}
	return u.Provider
}

// Fetch implements Credentials: one FetchSecret call to the URI's provider.
func (p *ProviderCredentials) Fetch(ctx context.Context, uri, sandboxSPIFFEID string) ([]byte, error) {
	pr, err := p.route(uri, rpcFetchSecret)
	if err != nil {
		return nil, err
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = CredentialTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	resp, err := pr.Client.FetchSecret(ctx, &credproviderv1.FetchSecretRequest{Uri: uri, SandboxSpiffeId: sandboxSPIFFEID})
	if err != nil {
		return nil, err
	}
	return resp.GetOpaqueBytes(), nil
}

// errNoProvider: the gateway runs with no Credentials at all. Unavailable,
// so 503.
var errNoProvider = status.Error(codes.Unavailable, "no credential provider configured")

// errRegistryNotLoaded: the gateway has not listed the CredentialProviders
// yet, so it cannot know which provider a URI names. Unavailable, 503.
var errRegistryNotLoaded = status.Error(codes.Unavailable, "the CredentialProviders are not listed yet")

// errProviderUnknown: the URI's host is no registered provider.
// Refused, 403, with its own decision reason, credential_provider_unknown.
var errProviderUnknown = status.Error(codes.FailedPrecondition, "the credential URI names no registered provider")

// errProviderRPC: the provider is registered but does not declare the RPC
// the effect needs (a FetchSecret URI on an AWS-only provider, say). 403.
var errProviderRPC = status.Error(codes.FailedPrecondition, "the credential URI's provider does not serve this RPC")

// Gateway-side credential failures, reported in credential.failure beside
// the providers' FailureReason names.
const (
	failureHeaderRepeated     = "HEADER_REPEATED"
	failureHeaderTooLarge     = "HEADER_TOO_LARGE"
	failureProviderError      = "PROVIDER_ERROR"
	failureProviderNotConfig  = "PROVIDER_NOT_CONFIGURED"
	failureProviderNotRegistr = "PROVIDER_NOT_REGISTERED"
	failureProviderRPC        = "PROVIDER_RPC_NOT_SERVED"
	failureRegistryNotLoaded  = "PROVIDER_REGISTRY_NOT_LOADED"
)

// calledNoProvider reports whether err is one of the gateway's own routing
// refusals, made before any call (so no call latency is observed).
func calledNoProvider(err error) bool {
	return errors.Is(err, errRegistryNotLoaded) || errors.Is(err, errProviderUnknown) || errors.Is(err, errProviderRPC)
}

// failureOf names a provider error for the decision event and the metric:
// the provider's FailureReason, one of the gateway's routing refusals, or
// PROVIDER_ERROR when the error carries none (transport failures, the
// client's own deadline).
func failureOf(err error) string {
	switch {
	case errors.Is(err, errNoProvider):
		return failureProviderNotConfig
	case errors.Is(err, errProviderUnknown):
		return failureProviderNotRegistr
	case errors.Is(err, errProviderRPC):
		return failureProviderRPC
	case errors.Is(err, errRegistryNotLoaded):
		return failureRegistryNotLoaded
	}
	if r := credprovider.Reason(err); r != credproviderv1.FailureReason_FAILURE_REASON_UNSPECIFIED {
		return r.String()
	}
	return failureProviderError
}

// refusalOf is the status and reason the Guest gets for a provider error:
// credential_provider_unknown for an unregistered provider, else 403
// credential_refused or 503 credential_unavailable by HTTPStatus.
func refusalOf(err error) (int, Reason) {
	if errors.Is(err, errProviderUnknown) {
		return 403, ReasonCredentialProviderUnknown
	}
	if credprovider.HTTPStatus(err) == 403 {
		return 403, ReasonCredentialRefused
	}
	return 503, ReasonCredentialUnavailable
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
			Help: "Credential Provider and token calls by the Egress Gateway, by result: ok, the provider's or boxe-identity's FailureReason (CALLER_NOT_EGRESS_GATEWAY is a deployment fault), PROVIDER_ERROR or PROVIDER_NOT_CONFIGURED; and requests refused before a call (HEADER_REPEATED, PROVIDER_REGISTRY_NOT_LOADED, PROVIDER_NOT_REGISTERED, PROVIDER_RPC_NOT_SERVED) or after one (HEADER_TOO_LARGE).",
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
