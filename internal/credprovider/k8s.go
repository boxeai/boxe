package credprovider

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	credproviderv1 "github.com/boxeai/boxe/api/proto/boxe/credprovider/v1"
	"github.com/boxeai/boxe/internal/credentialuri"
	"github.com/boxeai/boxe/internal/spiffeid"
	"github.com/boxeai/boxe/internal/tlsconfig"
)

// secretReadTimeout bounds each Secret GET, inside the caller's deadline.
const secretReadTimeout = 3 * time.Second

// K8sServer implements boxe.credprovider.v1.CredentialProviderService over
// Kubernetes Secrets, for URIs of provider k8s.boxe.ai: FetchSecret for
// <namespace>/<secret>/<key>, FetchAWSCredentials for static AWS keys at
// <namespace>/<secret>. Access is the namespace policy's, as Agent
// Substrate's: a Sandbox namespace may read the Secrets of the namespaces
// granted to it, narrowed by a grant's label selector when it has one. It
// keeps no copy of any Secret: each call is one direct GET, so a rotated
// Secret is served on the next call.
type K8sServer struct {
	credproviderv1.UnimplementedCredentialProviderServiceServer

	trustDomain string
	gateway     spiffeid.ID
	client      kubernetes.Interface
	policy      atomic.Pointer[NamespacePolicy]
	log         *slog.Logger
}

// NewK8sServer returns the provider for trustDomain, answering only the
// Egress Gateway of installNamespace. client must be a direct API client;
// policy is the initial namespace policy (may be replaced live via SetPolicy).
func NewK8sServer(trustDomain, installNamespace string, client kubernetes.Interface, policy *NamespacePolicy, log *slog.Logger) (*K8sServer, error) {
	gw, err := GatewayID(trustDomain, installNamespace)
	if err != nil {
		return nil, err
	}
	if policy == nil {
		return nil, errors.New("k8s provider needs a namespace policy")
	}
	if log == nil {
		log = slog.Default()
	}
	s := &K8sServer{trustDomain: trustDomain, gateway: gw, client: client, log: log}
	s.policy.Store(policy)
	return s, nil
}

// SetPolicy atomically replaces the active namespace policy. A nil policy
// installs an empty (default-deny) policy.
func (s *K8sServer) SetPolicy(policy *NamespacePolicy) {
	if policy == nil {
		policy = EmptyNamespacePolicy()
	}
	s.policy.Store(policy)
}

// FetchSecret runs the contract's checks in order and serves on success.
func (s *K8sServer) FetchSecret(ctx context.Context, req *credproviderv1.FetchSecretRequest) (*credproviderv1.FetchSecretResponse, error) {
	value, rv, r := s.fetch(ctx, req)
	// Only the URI and the identity are logged, never the value.
	log := s.log.With("sandbox_spiffe_id", req.GetSandboxSpiffeId(), "uri", req.GetUri())
	if r != nil {
		log.Info("refused credential", "code", r.Code.String(), "detail", r.Msg)
		return nil, r.Status()
	}
	log.Info("served credential", "resource_version", rv)
	return &credproviderv1.FetchSecretResponse{OpaqueBytes: value}, nil
}

// parseURI is check 2: the URI parses, names provider and has the shape
// parse wants.
func parseURI[T any](raw, provider string, parse func(credentialuri.URI) (T, error)) (T, *Refusal) {
	var zero T
	if raw == "" {
		return zero, Refuse(codes.InvalidArgument, "uri is missing")
	}
	u, err := credentialuri.Parse(raw)
	if err != nil {
		return zero, Refuse(codes.InvalidArgument, "uri %v", err)
	}
	if u.Provider != provider {
		return zero, Refuse(codes.InvalidArgument, "uri names provider %s; this provider is %s", u.Provider, provider)
	}
	v, err := parse(u)
	if err != nil {
		return zero, Refuse(codes.InvalidArgument, "uri %v", err)
	}
	return v, nil
}

// authorize is checks 3 and 4: the Sandbox identity, then the namespace
// policy, before anything is read. It returns the Sandbox's namespace.
func (s *K8sServer) authorize(pol *NamespacePolicy, spiffeID, secretNS string) (string, *Refusal) {
	sbxNS, _, err := sandboxIdentity(s.trustDomain, spiffeID)
	if err != nil {
		return "", Refuse(codes.InvalidArgument, "sandbox_spiffe_id: %v", err)
	}
	if !pol.Allowed(sbxNS, secretNS) {
		return "", Refuse(codes.PermissionDenied,
			"namespace %q is not permitted to resolve Secrets in namespace %q", sbxNS, secretNS)
	}
	return sbxNS, nil
}

// secret is checks 5 and 6: one direct GET, then the grant's label
// selector. A missing Secret is PERMISSION_DENIED, as a refused one is, so a
// granted namespace's Secret names are not probed through the provider.
func (s *K8sServer) secret(ctx context.Context, pol *NamespacePolicy, sbxNS, ns, name string) (*corev1.Secret, *Refusal) {
	getCtx, cancel := context.WithTimeout(ctx, secretReadTimeout)
	defer cancel()
	sec, err := s.client.CoreV1().Secrets(ns).Get(getCtx, name, metav1.GetOptions{})
	switch {
	case err == nil:
	case apierrors.IsNotFound(err):
		return nil, Refuse(codes.PermissionDenied, "Secret %s/%s not found", ns, name)
	case apierrors.IsForbidden(err):
		return nil, Refuse(codes.PermissionDenied, "not permitted to read Secret %s/%s", ns, name)
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(getCtx.Err(), context.DeadlineExceeded) || apierrors.IsTimeout(err) || apierrors.IsServerTimeout(err):
		return nil, Refuse(codes.DeadlineExceeded, "reading Secret %s/%s timed out", ns, name)
	default:
		// The API error names the object, never its data.
		s.log.Error("reading Secret", "secret_namespace", ns, "secret_name", name, "err", err)
		return nil, Refuse(codes.Unavailable, "cannot read Secret %s/%s", ns, name)
	}
	if !pol.AllowedSecret(sbxNS, ns, sec.Labels) {
		return nil, Refuse(codes.PermissionDenied, "namespace %q is not permitted to resolve Secret %s/%s", sbxNS, ns, name)
	}
	return sec, nil
}

func (s *K8sServer) fetch(ctx context.Context, req *credproviderv1.FetchSecretRequest) ([]byte, string, *Refusal) {
	// 1: the caller is the Egress Gateway. Nothing else is looked at first.
	if r := callerIs(ctx, s.gateway); r != nil {
		return nil, "", r
	}
	// 2: the URI.
	ref, r := parseURI(req.GetUri(), credentialuri.ProviderK8s, credentialuri.ParseK8sSecretKey)
	if r != nil {
		return nil, "", r
	}
	pol := s.policy.Load()
	// 3, 4: the Sandbox, and the namespace policy, before anything is read.
	sbxNS, r := s.authorize(pol, req.GetSandboxSpiffeId(), ref.Namespace)
	if r != nil {
		return nil, "", r
	}
	// 5, 6: the live Secret, and the grant's label selector.
	sec, r := s.secret(ctx, pol, sbxNS, ref.Namespace, ref.Name)
	if r != nil {
		return nil, "", r
	}
	// 7: the key. The gateway checks the value.
	v, ok := sec.Data[ref.Key]
	if !ok {
		return nil, "", Refuse(codes.NotFound, "Secret %s/%s has no key %q", ref.Namespace, ref.Name, ref.Key)
	}
	return v, sec.ResourceVersion, nil
}

// FetchAWSCredentials serves static AWS keys: a k8s.boxe.ai URI
// <namespace>/<secret> naming a Secret with the fixed keys AWS_ACCESS_KEY_ID
// and AWS_SECRET_ACCESS_KEY, under the same caller check and namespace policy as
// FetchSecret. Read afresh on every call, never cached.
func (s *K8sServer) FetchAWSCredentials(ctx context.Context, req *credproviderv1.FetchAWSCredentialsRequest) (*credproviderv1.FetchAWSCredentialsResponse, error) {
	c, rv, r := s.static(ctx, req)
	log := s.log.With("sandbox_spiffe_id", req.GetSandboxSpiffeId(), "uri", req.GetUri())
	if r != nil {
		log.Info("refused credential", "code", r.Code.String(), "detail", r.Msg)
		return nil, r.Status()
	}
	log.Info("served credential", "resource_version", rv, "source", "static keys")
	return &credproviderv1.FetchAWSCredentialsResponse{AccessKeyId: c.AccessKeyID, SecretAccessKey: c.SecretAccessKey}, nil
}

func (s *K8sServer) static(ctx context.Context, req *credproviderv1.FetchAWSCredentialsRequest) (AWSCredentials, string, *Refusal) {
	if r := callerIs(ctx, s.gateway); r != nil {
		return AWSCredentials{}, "", r
	}
	ref, r := parseURI(req.GetUri(), credentialuri.ProviderK8s, credentialuri.ParseK8sSecret)
	if r != nil {
		return AWSCredentials{}, "", r
	}
	pol := s.policy.Load()
	sbxNS, r := s.authorize(pol, req.GetSandboxSpiffeId(), ref.Namespace)
	if r != nil {
		return AWSCredentials{}, "", r
	}
	sec, r := s.secret(ctx, pol, sbxNS, ref.Namespace, ref.Name)
	if r != nil {
		return AWSCredentials{}, "", r
	}
	// Both keys, each value.
	var c AWSCredentials
	for _, k := range []string{StaticAccessKeyIDKey, StaticSecretAccessKeyKey} {
		v, ok := sec.Data[k]
		if !ok {
			return AWSCredentials{}, "", Refuse(codes.NotFound, "Secret %s/%s has no key %q", ref.Namespace, ref.Name, k)
		}
		if err := checkAWSValue(v); err != nil {
			return AWSCredentials{}, "", Refuse(codes.FailedPrecondition, "Secret %s/%s key %s: %v", ref.Namespace, ref.Name, k, err)
		}
		if k == StaticAccessKeyIDKey {
			if !accessKeyIDRe.MatchString(string(v)) {
				return AWSCredentials{}, "", Refuse(codes.FailedPrecondition,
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
// caller gets UNAUTHENTICATED from the RPC rather
// than an opaque handshake failure. Which caller may fetch is decided by
// the RPC, before anything is read.
func HandshakeAuthorizer(trustDomain string) tlsconfig.Authorizer {
	return tlsconfig.AuthorizeMatch(func(id spiffeid.ID) bool { return id.TrustDomain == trustDomain })
}

// callerIs checks that the verified peer is exactly want, the Egress
// Gateway. The server must be built on tlsconfig.Source.ServerConfig, which
// fails any handshake whose client certificate does not chain to the
// component trust bundle.
func callerIs(ctx context.Context, want spiffeid.ID) *Refusal {
	no := Refuse(codes.Unauthenticated, "caller is not the Egress Gateway")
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
