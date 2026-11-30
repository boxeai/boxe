package egress

import (
	"bytes"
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
// names and values). The sandboxToken and resignAwsSigV4 effects refuse a
// request whose headers would pass it once they are written.
const MaxRequestHeaderBytes = 60 * 1024

// Credentials resolves a rule's credential URI, for the Sandbox's SPIFFE
// ID, into a credential: at the provider the URI's host names among the
// CredentialProviders. Fetch is FetchSecret, FetchAWS
// FetchAWSCredentials. A refusal is a gRPC status as
// docs/dev/contracts/credential-provider.md describes, read with
// credprovider.HTTPStatus, or one of the gateway's own routing refusals
// (errRegistryNotLoaded, errProviderUnknown, errProviderRPC). A secret is
// never cached: each injected request is one call, so a rotated or deleted
// Secret, or a revoked grant, takes effect on the next request.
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

// errNoProvider: the gateway runs with no Credentials at all. A
// configuration fault: 500, credential_provider_unknown.
var errNoProvider = status.Error(codes.FailedPrecondition, "no credential provider configured")

// errRegistryNotLoaded: the gateway has not listed the CredentialProviders
// yet, so it cannot know which provider a URI names. Unavailable, 503.
var errRegistryNotLoaded = status.Error(codes.Unavailable, "the CredentialProviders are not listed yet")

// errProviderUnknown: the URI's host is no registered provider. 500,
// credential_provider_unknown.
var errProviderUnknown = status.Error(codes.FailedPrecondition, "the credential URI names no registered provider")

// errProviderRPC: the provider is registered but does not declare the RPC
// the effect needs (a FetchSecret URI on an AWS-only provider, say). 500,
// credential_provider_unknown.
var errProviderRPC = status.Error(codes.FailedPrecondition, "the credential URI's provider does not serve this RPC")

// errUnusableValue: the provider served a value the gateway cannot write
// (SanitizeSecret) or sign with. 503, credential_unavailable.
var errUnusableValue = status.Error(codes.Unavailable, "the provider served an unusable credential")

// Gateway-side failures still named in credential.failure, by the
// resignAwsSigV4 and sandboxToken effects.
const (
	failureHeaderTooLarge    = "HEADER_TOO_LARGE"
	failureProviderNotConfig = "PROVIDER_NOT_CONFIGURED"
)

// calledNoProvider reports whether err is one of the gateway's own routing
// refusals, made before any call (so no call latency is observed).
func calledNoProvider(err error) bool {
	return errors.Is(err, errNoProvider) || errors.Is(err, errRegistryNotLoaded) || errors.Is(err, errProviderUnknown) || errors.Is(err, errProviderRPC)
}

// misconfigured reports whether err is a fault of the install or the
// policy rather than of this request: no provider serves the URI.
func misconfigured(err error) bool {
	return errors.Is(err, errNoProvider) || errors.Is(err, errProviderUnknown) || errors.Is(err, errProviderRPC)
}

// refusalOf is the status and reason the Guest gets for a credential
// error, as Agent Substrate maps it: 500 credential_provider_unknown when
// no provider serves the URI, else 403 credential_refused or 503
// credential_unavailable by HTTPStatus.
func refusalOf(err error) (int, Reason) {
	if misconfigured(err) {
		return 500, ReasonCredentialProviderUnknown
	}
	if credprovider.HTTPStatus(err) == 403 {
		return 403, ReasonCredentialRefused
	}
	return 503, ReasonCredentialUnavailable
}

// SanitizeSecret is what the gateway writes after the prefix, as Agent
// Substrate does: the served value with trailing CR and LF trimmed. An
// empty value, or one still holding a control character, is refused.
func SanitizeSecret(v []byte) ([]byte, error) {
	v = bytes.TrimRight(v, "\r\n")
	if len(v) == 0 {
		return nil, errors.New("the credential is empty")
	}
	for _, b := range v {
		if b < 0x20 || b == 0x7f {
			return nil, errors.New("the credential contains a control character")
		}
	}
	return v, nil
}

// CredentialMetrics counts credential fetches by result: "ok", the HTTP
// status a provider failure was answered with, or one of the gateway's own
// failures. Every value comes from a closed set.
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
			Help: "Credential Provider and token calls by the Egress Gateway, by result: ok; for a Credential Provider the status the request was refused with (403, 500, 503); for boxe-identity its FailureReason; and the gateway's own SigV4 and Sandbox Token failures.",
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
