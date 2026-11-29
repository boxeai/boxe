package credprovider

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	credproviderv1 "github.com/samueltorres/boxe/api/proto/boxe/credprovider/v1"
	"github.com/samueltorres/boxe/internal/spiffeid"
	"github.com/samueltorres/boxe/internal/tlsconfig"
)

// DefaultReadTimeout bounds each Secret GET, inside the caller's deadline.
const DefaultReadTimeout = 3 * time.Second

// K8sServer implements boxe.credprovider.v1.CredentialProviderService over
// Kubernetes Secrets. It keeps no copy of any Secret: each call is one direct
// GET, so a rotated Secret is served on the next call.
type K8sServer struct {
	credproviderv1.UnimplementedCredentialProviderServiceServer

	trustDomain string
	gateway     spiffeid.ID
	client      kubernetes.Interface
	readTimeout time.Duration
	log         *slog.Logger
}

// NewK8sServer returns the provider for trustDomain, answering only the
// Egress Gateway of installNamespace. client must be a direct API client.
func NewK8sServer(trustDomain, installNamespace string, client kubernetes.Interface, log *slog.Logger) (*K8sServer, error) {
	gw, err := GatewayID(trustDomain, installNamespace)
	if err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.Default()
	}
	return &K8sServer{trustDomain: trustDomain, gateway: gw, client: client, readTimeout: DefaultReadTimeout, log: log}, nil
}

// FetchCredential runs the contract's checks in order and serves on success.
func (s *K8sServer) FetchCredential(ctx context.Context, req *credproviderv1.FetchCredentialRequest) (*credproviderv1.FetchCredentialResponse, error) {
	ref := req.GetReference().GetSecretKey()
	value, rv, r := s.fetch(ctx, req)
	// Only references and identities are logged, never the value.
	log := s.log.With("sandbox_spiffe_id", req.GetSandboxSpiffeId(),
		"secret_namespace", ref.GetNamespace(), "secret_name", ref.GetName(), "secret_key", ref.GetKey())
	if r != nil {
		log.Info("refused credential", "code", r.Code.String(), "reason", r.Reason.String(), "detail", r.Msg)
		return nil, r.Status(ref)
	}
	log.Info("served credential", "resource_version", rv)
	return &credproviderv1.FetchCredentialResponse{Value: value}, nil
}

func (s *K8sServer) fetch(ctx context.Context, req *credproviderv1.FetchCredentialRequest) ([]byte, string, *Refusal) {
	// 1: the caller is the Egress Gateway. Nothing else is looked at first.
	if r := s.caller(ctx); r != nil {
		return nil, "", r
	}
	// 2: the request and its reference kind.
	if req.GetReference() == nil || req.GetReference().GetKind() == nil {
		return nil, "", Refuse(credproviderv1.FailureReason_REQUEST_INVALID, "reference is missing")
	}
	ref := req.GetReference().GetSecretKey()
	if ref == nil {
		return nil, "", Refuse(credproviderv1.FailureReason_REFERENCE_UNSUPPORTED, "this provider serves only Kubernetes Secret key references")
	}
	if r := CheckReference(ref); r != nil {
		return nil, "", r
	}
	// 3: the Sandbox identity.
	sbxNS, err := SandboxNamespace(s.trustDomain, req.GetSandboxSpiffeId())
	if err != nil {
		return nil, "", Refuse(credproviderv1.FailureReason_SANDBOX_ID_INVALID, "sandbox_spiffe_id: %v", err)
	}
	// 4: the Team boundary, before anything is read.
	if ref.Namespace != sbxNS {
		return nil, "", Refuse(credproviderv1.FailureReason_NAMESPACE_MISMATCH,
			"Secret namespace %q is not the Sandbox's namespace %q", ref.Namespace, sbxNS)
	}
	// 5: the live Secret.
	getCtx, cancel := context.WithTimeout(ctx, s.readTimeout)
	defer cancel()
	sec, err := s.client.CoreV1().Secrets(ref.Namespace).Get(getCtx, ref.Name, metav1.GetOptions{})
	switch {
	case err == nil:
	case apierrors.IsNotFound(err):
		return nil, "", Refuse(credproviderv1.FailureReason_SECRET_NOT_FOUND, "Secret %s/%s not found", ref.Namespace, ref.Name)
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(getCtx.Err(), context.DeadlineExceeded) || apierrors.IsTimeout(err) || apierrors.IsServerTimeout(err):
		return nil, "", Refuse(credproviderv1.FailureReason_DEPENDENCY_TIMEOUT, "reading Secret %s/%s timed out", ref.Namespace, ref.Name)
	default:
		// The API error names the object, never its data.
		s.log.Error("reading Secret", "secret_namespace", ref.Namespace, "secret_name", ref.Name, "err", err)
		return nil, "", Refuse(credproviderv1.FailureReason_DEPENDENCY_UNAVAILABLE, "cannot read Secret %s/%s", ref.Namespace, ref.Name)
	}
	// 6: the owner offered it.
	if sec.Labels[EnabledLabel] != "true" {
		return nil, "", Refuse(credproviderv1.FailureReason_SECRET_NOT_ENABLED,
			"Secret %s/%s does not carry label %s=true", ref.Namespace, ref.Name, EnabledLabel)
	}
	// 7: the key.
	v, ok := sec.Data[ref.Key]
	if !ok {
		return nil, "", Refuse(credproviderv1.FailureReason_KEY_NOT_FOUND, "Secret %s/%s has no key %q", ref.Namespace, ref.Name, ref.Key)
	}
	// 8: the value.
	if r := CheckValue(v); r != nil {
		r.Msg = "Secret " + ref.Namespace + "/" + ref.Name + " key " + ref.Key + ": " + r.Msg
		return nil, "", r
	}
	return v, sec.ResourceVersion, nil
}

// HandshakeAuthorizer is the provider's TLS-level check: any component
// certificate of the trust domain completes the handshake, so that a wrong
// caller gets UNAUTHENTICATED / CALLER_NOT_EGRESS_GATEWAY from the RPC rather
// than an opaque handshake failure. Which caller may fetch is decided by
// FetchCredential, before anything is read.
func HandshakeAuthorizer(trustDomain string) tlsconfig.Authorizer {
	return tlsconfig.AuthorizeMatch(func(id spiffeid.ID) bool { return id.TrustDomain == trustDomain })
}

// caller checks that the verified peer is exactly the Egress Gateway. The
// server must be built on tlsconfig.Source.ServerConfig, which fails any
// handshake whose client certificate does not chain to the component trust
// bundle.
func (s *K8sServer) caller(ctx context.Context) *Refusal { return callerIs(ctx, s.gateway) }

// FetchAWSCredentials is not served here: after the caller check, every
// request is refused as REFERENCE_UNSUPPORTED (boxe-credprovider-aws serves
// it).
func (s *K8sServer) FetchAWSCredentials(ctx context.Context, req *credproviderv1.FetchAWSCredentialsRequest) (*credproviderv1.FetchAWSCredentialsResponse, error) {
	r := s.caller(ctx)
	if r == nil {
		r = Refuse(credproviderv1.FailureReason_REFERENCE_UNSUPPORTED, "this provider serves only Kubernetes Secret key references")
	}
	return nil, r.AWSStatus(req.GetReference())
}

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
