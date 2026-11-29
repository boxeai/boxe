package credprovider

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	credproviderv1 "github.com/samueltorres/boxe/api/proto/boxe/credprovider/v1"
	"github.com/samueltorres/boxe/internal/credentialuri"
	"github.com/samueltorres/boxe/internal/spiffeid"
	"github.com/samueltorres/boxe/internal/tlsconfig"
)

// DefaultReadTimeout bounds each Secret GET, inside the caller's deadline.
const DefaultReadTimeout = 3 * time.Second

// K8sServer implements boxe.credprovider.v1.CredentialProviderService over
// Kubernetes Secrets, for URIs of provider k8s.boxe.dev (D90): FetchSecret
// for <namespace>/<secret>/<key>, FetchAWSCredentials for static AWS keys
// at <namespace>/<secret> (D93). Access is the grant table's (D91) and the
// Secret's opt-in label's (D11), both required. It keeps no copy of any
// Secret: each call is one direct GET, so a rotated Secret is served on the
// next call.
type K8sServer struct {
	credproviderv1.UnimplementedCredentialProviderServiceServer

	trustDomain string
	gateway     spiffeid.ID
	client      kubernetes.Interface
	grants      *Grants
	readTimeout time.Duration
	log         *slog.Logger
}

// NewK8sServer returns the provider for trustDomain, answering only the
// Egress Gateway of installNamespace. client must be a direct API client;
// grants is the live grant table (WatchGrants), and refuses everything until
// it is loaded.
func NewK8sServer(trustDomain, installNamespace string, client kubernetes.Interface, grants *Grants, log *slog.Logger) (*K8sServer, error) {
	gw, err := GatewayID(trustDomain, installNamespace)
	if err != nil {
		return nil, err
	}
	if grants == nil {
		return nil, errors.New("k8s provider needs a grant table")
	}
	if log == nil {
		log = slog.Default()
	}
	return &K8sServer{trustDomain: trustDomain, gateway: gw, client: client, grants: grants, readTimeout: DefaultReadTimeout, log: log}, nil
}

// FetchSecret runs the contract's checks in order and serves on success.
func (s *K8sServer) FetchSecret(ctx context.Context, req *credproviderv1.FetchSecretRequest) (*credproviderv1.FetchSecretResponse, error) {
	value, rv, r := s.fetch(ctx, req)
	// Only the URI and the identity are logged, never the value.
	log := s.log.With("sandbox_spiffe_id", req.GetSandboxSpiffeId(), "uri", req.GetUri())
	if r != nil {
		log.Info("refused credential", "code", r.Code.String(), "reason", r.Reason.String(), "detail", r.Msg)
		return nil, r.Status(req.GetUri())
	}
	log.Info("served credential", "resource_version", rv)
	return &credproviderv1.FetchSecretResponse{OpaqueBytes: value}, nil
}

// parseURI is check 2: the URI parses, names this provider and has the
// shape parse wants.
func parseURI[T any](raw string, parse func(credentialuri.URI) (T, error)) (T, *Refusal) {
	var zero T
	if raw == "" {
		return zero, Refuse(credproviderv1.FailureReason_REQUEST_INVALID, "uri is missing")
	}
	u, err := credentialuri.Parse(raw)
	if err != nil {
		return zero, Refuse(credproviderv1.FailureReason_REQUEST_INVALID, "uri %v", err)
	}
	if u.Provider != credentialuri.ProviderK8s {
		return zero, Refuse(credproviderv1.FailureReason_REFERENCE_UNSUPPORTED, "uri names provider %s; this provider is %s", u.Provider, credentialuri.ProviderK8s)
	}
	v, err := parse(u)
	if err != nil {
		return zero, Refuse(credproviderv1.FailureReason_REQUEST_INVALID, "uri %v", err)
	}
	return v, nil
}

// authorize is checks 3 and 4: the Sandbox identity, then the grant table,
// before anything is read.
func (s *K8sServer) authorize(spiffeID, secretNS string) *Refusal {
	sbxNS, err := SandboxNamespace(s.trustDomain, spiffeID)
	if err != nil {
		return Refuse(credproviderv1.FailureReason_SANDBOX_ID_INVALID, "sandbox_spiffe_id: %v", err)
	}
	allowed, ready := s.grants.Allowed(sbxNS, secretNS)
	switch {
	case !ready:
		return Refuse(credproviderv1.FailureReason_DEPENDENCY_UNAVAILABLE, "the grant table is not loaded yet")
	case !allowed:
		return Refuse(credproviderv1.FailureReason_NAMESPACE_NOT_GRANTED,
			"the grant table does not let Sandboxes of namespace %q read Secrets in namespace %q", sbxNS, secretNS)
	}
	return nil
}

// secret is checks 5 and 6: one direct GET, then the opt-in label.
func (s *K8sServer) secret(ctx context.Context, ns, name string) (*corev1.Secret, *Refusal) {
	getCtx, cancel := context.WithTimeout(ctx, s.readTimeout)
	defer cancel()
	sec, err := s.client.CoreV1().Secrets(ns).Get(getCtx, name, metav1.GetOptions{})
	switch {
	case err == nil:
	case apierrors.IsNotFound(err):
		return nil, Refuse(credproviderv1.FailureReason_SECRET_NOT_FOUND, "Secret %s/%s not found", ns, name)
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(getCtx.Err(), context.DeadlineExceeded) || apierrors.IsTimeout(err) || apierrors.IsServerTimeout(err):
		return nil, Refuse(credproviderv1.FailureReason_DEPENDENCY_TIMEOUT, "reading Secret %s/%s timed out", ns, name)
	default:
		// The API error names the object, never its data.
		s.log.Error("reading Secret", "secret_namespace", ns, "secret_name", name, "err", err)
		return nil, Refuse(credproviderv1.FailureReason_DEPENDENCY_UNAVAILABLE, "cannot read Secret %s/%s", ns, name)
	}
	// The owner offered it (D11), even in a granted namespace.
	if sec.Labels[EnabledLabel] != "true" {
		return nil, Refuse(credproviderv1.FailureReason_SECRET_NOT_ENABLED,
			"Secret %s/%s does not carry label %s=true", ns, name, EnabledLabel)
	}
	return sec, nil
}

func (s *K8sServer) fetch(ctx context.Context, req *credproviderv1.FetchSecretRequest) ([]byte, string, *Refusal) {
	// 1: the caller is the Egress Gateway. Nothing else is looked at first.
	if r := s.caller(ctx); r != nil {
		return nil, "", r
	}
	// 2: the URI.
	ref, r := parseURI(req.GetUri(), credentialuri.ParseK8sSecretKey)
	if r != nil {
		return nil, "", r
	}
	// 3, 4: the Sandbox, and the grant table, before anything is read.
	if r := s.authorize(req.GetSandboxSpiffeId(), ref.Namespace); r != nil {
		return nil, "", r
	}
	// 5, 6: the live Secret and its label.
	sec, r := s.secret(ctx, ref.Namespace, ref.Name)
	if r != nil {
		return nil, "", r
	}
	// 7: the key.
	v, ok := sec.Data[ref.Key]
	if !ok {
		return nil, "", Refuse(credproviderv1.FailureReason_KEY_NOT_FOUND, "Secret %s/%s has no key %q", ref.Namespace, ref.Name, ref.Key)
	}
	// 8 to 10: the value.
	if r := CheckValue(v); r != nil {
		r.Msg = "Secret " + ref.Namespace + "/" + ref.Name + " key " + ref.Key + ": " + r.Msg
		return nil, "", r
	}
	return v, sec.ResourceVersion, nil
}

// FetchAWSCredentials serves static AWS keys (D93): a k8s.boxe.dev URI
// <namespace>/<secret> naming a Secret with the fixed keys AWS_ACCESS_KEY_ID
// and AWS_SECRET_ACCESS_KEY, under the same caller check, grant table and
// label as FetchSecret. Read afresh on every call, never cached.
func (s *K8sServer) FetchAWSCredentials(ctx context.Context, req *credproviderv1.FetchAWSCredentialsRequest) (*credproviderv1.FetchAWSCredentialsResponse, error) {
	c, rv, r := s.static(ctx, req)
	log := s.log.With("sandbox_spiffe_id", req.GetSandboxSpiffeId(), "uri", req.GetUri())
	if r != nil {
		log.Info("refused credential", "code", r.Code.String(), "reason", r.Reason.String(), "detail", r.Msg)
		return nil, r.Status(req.GetUri())
	}
	log.Info("served credential", "resource_version", rv, "source", "static keys")
	return &credproviderv1.FetchAWSCredentialsResponse{AccessKeyId: c.AccessKeyID, SecretAccessKey: c.SecretAccessKey}, nil
}

func (s *K8sServer) static(ctx context.Context, req *credproviderv1.FetchAWSCredentialsRequest) (AWSCredentials, string, *Refusal) {
	if r := s.caller(ctx); r != nil {
		return AWSCredentials{}, "", r
	}
	ref, r := parseURI(req.GetUri(), credentialuri.ParseK8sSecret)
	if r != nil {
		return AWSCredentials{}, "", r
	}
	if r := s.authorize(req.GetSandboxSpiffeId(), ref.Namespace); r != nil {
		return AWSCredentials{}, "", r
	}
	sec, r := s.secret(ctx, ref.Namespace, ref.Name)
	if r != nil {
		return AWSCredentials{}, "", r
	}
	// Both keys, each value (D37 for the access key ID).
	var c AWSCredentials
	for _, k := range []string{StaticAccessKeyIDKey, StaticSecretAccessKeyKey} {
		v, ok := sec.Data[k]
		if !ok {
			return AWSCredentials{}, "", Refuse(credproviderv1.FailureReason_KEY_NOT_FOUND, "Secret %s/%s has no key %q", ref.Namespace, ref.Name, k)
		}
		if r := CheckValue(v); r != nil {
			r.Msg = "Secret " + ref.Namespace + "/" + ref.Name + " key " + k + ": " + r.Msg
			return AWSCredentials{}, "", r
		}
		if k == StaticAccessKeyIDKey {
			if !accessKeyIDRe.MatchString(string(v)) {
				return AWSCredentials{}, "", Refuse(credproviderv1.FailureReason_VALUE_INVALID,
					"Secret %s/%s key %s: an access key ID is 1 to 128 letters, digits, '_' or '-'", ref.Namespace, ref.Name, k)
			}
			c.AccessKeyID = string(v)
		} else {
			c.SecretAccessKey = string(v)
		}
	}
	return c, sec.ResourceVersion, nil
}

// HandshakeAuthorizer is the provider's TLS-level check: any component
// certificate of the trust domain completes the handshake, so that a wrong
// caller gets UNAUTHENTICATED / CALLER_NOT_EGRESS_GATEWAY from the RPC rather
// than an opaque handshake failure. Which caller may fetch is decided by
// the RPC, before anything is read.
func HandshakeAuthorizer(trustDomain string) tlsconfig.Authorizer {
	return tlsconfig.AuthorizeMatch(func(id spiffeid.ID) bool { return id.TrustDomain == trustDomain })
}

// caller checks that the verified peer is exactly the Egress Gateway. The
// server must be built on tlsconfig.Source.ServerConfig, which fails any
// handshake whose client certificate does not chain to the component trust
// bundle.
func (s *K8sServer) caller(ctx context.Context) *Refusal { return callerIs(ctx, s.gateway) }

// callerIs checks that the verified peer is exactly want.
func callerIs(ctx context.Context, want spiffeid.ID) *Refusal {
	no := Refuse(credproviderv1.FailureReason_CALLER_NOT_EGRESS_GATEWAY, "caller is not the Egress Gateway")
	p, ok := peer.FromContext(ctx)
	if !ok {
		return no
	}
	info, ok := p.AuthInfo.(credentials.TLSInfo)
	// The chain was verified in the handshake (tlsconfig.ServerConfig's
	// VerifyConnection); VerifiedChains stays empty there by design.
	if !ok || len(info.State.PeerCertificates) == 0 {
		return no
	}
	id, err := spiffeid.FromCertificate(info.State.PeerCertificates[0])
	if err != nil || id != want {
		return no
	}
	return nil
}
