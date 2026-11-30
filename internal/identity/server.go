// Package identity is boxe-identity's MintSandboxCertificate, to
// docs/dev/contracts/identity-service.md: it checks that the caller is boxe-node
// on the node the Sandbox's pod runs on, that the pod UID matches the live pod
// and that the Sandbox has an identity, then issues a Sandbox Certificate
// (docs/dev/contracts/sandbox-certificate.md) from the Sandbox CA, taking only the
// public key from the request.
package identity

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 5280 key identifier, not a security function
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/url"
	"slices"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/metadata"

	identityv1 "github.com/samueltorres/boxe/api/proto/boxe/identity/v1"
	"github.com/samueltorres/boxe/internal/boxex509"
	"github.com/samueltorres/boxe/internal/localca"
	"github.com/samueltorres/boxe/internal/sandboxbinding"
	"github.com/samueltorres/boxe/internal/sandboxcert"
	"github.com/samueltorres/boxe/internal/sandboxpod"
	"github.com/samueltorres/boxe/internal/spiffeid"
)

const (
	// ErrorDomain is the google.rpc.ErrorInfo domain of every refusal.
	ErrorDomain = "identity.boxe.dev"

	// SignerName scopes the Sandbox CA's ClusterTrustBundle. No
	// PodCertificateRequest is ever signed for it.
	SignerName = "boxe.dev/sandbox-identity"
	// TrustBundleName is the ClusterTrustBundle holding the Sandbox CA roots.
	TrustBundleName = "boxe.dev:sandbox-identity:primary"

	// MaxCSRBytes is the largest certificate_signing_request accepted.
	MaxCSRBytes = 4096

	// Backdate and Lifetime fix the leaf's validity per the profile.
	Backdate = 60 * time.Second
	Lifetime = 60 * time.Minute
	// MinTestLifetime is the shortest lifetime SetLifetime accepts.
	MinTestLifetime = time.Minute

	// apiTimeout bounds each GET, inside the caller's own deadline.
	apiTimeout = 5 * time.Second
)

// SandboxGVR is the agent-sandbox Sandbox resource read for each request.
var SandboxGVR = sandboxbinding.SandboxGVR

// PoolSource yields the current Sandbox CA pool, or nil when none is loaded.
type PoolSource interface {
	Current() *localca.Pool
}

// Server implements boxe.identity.v1.IdentityService.
type Server struct {
	identityv1.UnimplementedIdentityServiceServer

	trustDomain string
	nodeAgent   spiffeid.ID
	pods        kubernetes.Interface
	sandboxes   metadata.Interface
	pools       PoolSource
	now         func() time.Time
	// runtimeClasses: the install's sandboxRuntimeClasses (P5.10).
	runtimeClasses []string
	// lifetime is the issued leaf's lifetime: Lifetime unless SetLifetime
	// shortened it.
	lifetime time.Duration

	// Sandbox Tokens (token.go); nil tokenKeys refuses every token.
	tokenMinters []spiffeid.ID
	issuer       string
	tokenKeys    TokenKeySource
}

// NewServer returns a server for the given trust domain and install
// namespace. pods and sandboxes must be direct API clients, not caches.
// runtimeClasses are the install's sandboxRuntimeClasses: a Sandbox pod on
// any other RuntimeClass is refused a certificate. At least one is required.
func NewServer(trustDomain, installNamespace string, pods kubernetes.Interface, sandboxes metadata.Interface, pools PoolSource, runtimeClasses []string) (*Server, error) {
	if len(runtimeClasses) == 0 {
		return nil, errors.New("no sandbox runtime classes: every Sandbox Certificate would be refused")
	}
	nodeAgent, err := spiffeid.Component(trustDomain, installNamespace, "boxe-node")
	if err != nil {
		return nil, err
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
		trustDomain: trustDomain, nodeAgent: nodeAgent,
		pods: pods, sandboxes: sandboxes, pools: pools, now: time.Now,
		tokenMinters: minters, runtimeClasses: slices.Clone(runtimeClasses),
		lifetime: Lifetime,
	}, nil
}

// SetLifetime shortens the lifetime of the Sandbox Certificates the server
// issues, for tests that must see a certificate expire (P5.2: the identity
// service down past certificate expiry) without waiting an hour. It accepts
// MinTestLifetime to Lifetime: it can only shorten what the profile allows,
// never lengthen it. Renewal stays at 90% of the window, so a shorter
// lifetime only makes boxe-node renew more often.
func (s *Server) SetLifetime(d time.Duration) error {
	if d < MinTestLifetime || d > Lifetime {
		return fmt.Errorf("Sandbox Certificate lifetime %s is outside %s..%s", d, MinTestLifetime, Lifetime)
	}
	s.lifetime = d
	return nil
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

// status returns the refusal as the contract's gRPC status: the code, the
// message and exactly one ErrorInfo whose metadata is the request's pod
// namespace and name and nothing else.
func (r *refusal) status(req *identityv1.MintSandboxCertificateRequest) error {
	return r.statusWith(map[string]string{
		"pod_namespace": req.GetPodNamespace(),
		"pod_name":      req.GetPodName(),
	})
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
		// Cannot happen for an ErrorInfo; the bare code still tells the
		// client what to do.
		return st.Err()
	}
	return withInfo.Err()
}

// MintSandboxCertificate runs the contract's checks in order and issues on
// success.
func (s *Server) MintSandboxCertificate(ctx context.Context, req *identityv1.MintSandboxCertificateRequest) (*identityv1.MintSandboxCertificateResponse, error) {
	resp, node, r := s.mint(ctx, req)
	log := slog.With("pod_namespace", req.GetPodNamespace(), "pod_name", req.GetPodName(), "caller_node", node)
	if r != nil {
		log.Info("refused Sandbox Certificate", "code", r.code.String(), "reason", r.reason.String(), "detail", r.msg)
		return nil, r.status(req)
	}
	log.Info("issued Sandbox Certificate", "spiffe_id", resp.Identity.SpiffeId, "pod_uid", resp.Identity.PodUid,
		"sandbox_uid", resp.Identity.SandboxUid, "not_after", resp.NotAfter.AsTime().Format(time.RFC3339))
	return resp, nil
}

func (s *Server) mint(ctx context.Context, req *identityv1.MintSandboxCertificateRequest) (*identityv1.MintSandboxCertificateResponse, string, *refusal) {
	// 1 and 2: the caller.
	node, r := s.caller(ctx)
	if r != nil {
		return nil, "", r
	}
	// 3: the request's fields.
	if r := validateRequest(req); r != nil {
		return nil, node, r
	}
	// 4: the CSR parses and its self-signature verifies.
	csr, err := x509.ParseCertificateRequest(req.CertificateSigningRequest)
	if err != nil {
		return nil, node, refuse(codes.InvalidArgument, identityv1.FailureReason_CSR_INVALID, "certificate signing request does not parse")
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, node, refuse(codes.InvalidArgument, identityv1.FailureReason_CSR_INVALID, "certificate signing request signature does not verify")
	}
	// 5: the key is ECDSA P-256. Only this key is taken from the CSR.
	key, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, node, refuse(codes.InvalidArgument, identityv1.FailureReason_KEY_TYPE_UNSUPPORTED, "certificate signing request key is not ECDSA P-256")
	}
	// 6: the live pod.
	getCtx, cancel := context.WithTimeout(ctx, apiTimeout)
	defer cancel()
	pod, err := s.pods.CoreV1().Pods(req.PodNamespace).Get(getCtx, req.PodName, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		return nil, node, refuse(codes.NotFound, identityv1.FailureReason_POD_NOT_FOUND, "pod not found")
	case err != nil:
		slog.Error("reading pod", "pod_namespace", req.PodNamespace, "pod_name", req.PodName, "err", err)
		return nil, node, refuse(codes.Unavailable, identityv1.FailureReason_DEPENDENCY_UNAVAILABLE, "cannot read the pod")
	}
	// 7: on the caller's node. Nothing about the pod is revealed before this.
	if pod.Spec.NodeName == "" || pod.Spec.NodeName != node {
		return nil, node, refuse(codes.PermissionDenied, identityv1.FailureReason_POD_NOT_ON_CALLER_NODE, "pod is not scheduled to the caller's node")
	}
	// 8: the UID the caller saw.
	if string(pod.UID) != req.PodUid {
		return nil, node, refuse(codes.Aborted, identityv1.FailureReason_POD_UID_MISMATCH, "pod UID does not match the live pod")
	}
	// 9: active.
	if !sandboxbinding.Compute(pod, nil, s.trustDomain).Active {
		return nil, node, refuse(codes.FailedPrecondition, identityv1.FailureReason_POD_NOT_ACTIVE, "pod is terminating or has finished")
	}
	// 10: the live Sandbox and the binding.
	sbxName := sandboxbinding.SandboxName(pod)
	if sbxName == "" {
		return nil, node, refuse(codes.NotFound, identityv1.FailureReason_SANDBOX_NOT_FOUND, "pod has no Sandbox controller")
	}
	sbx, err := s.sandboxes.Resource(SandboxGVR).Namespace(pod.Namespace).Get(getCtx, sbxName, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		return nil, node, refuse(codes.NotFound, identityv1.FailureReason_SANDBOX_NOT_FOUND, "Sandbox not found")
	case err != nil:
		slog.Error("reading Sandbox", "namespace", pod.Namespace, "sandbox", sbxName, "err", err)
		return nil, node, refuse(codes.Unavailable, identityv1.FailureReason_DEPENDENCY_UNAVAILABLE, "cannot read the Sandbox")
	}
	b := sandboxbinding.Compute(pod, &sbx.ObjectMeta, s.trustDomain)
	// 11: Claimed or Direct.
	switch b.State {
	case sandboxbinding.Claimed, sandboxbinding.Direct:
	case sandboxbinding.NotSandbox:
		return nil, node, refuse(codes.NotFound, identityv1.FailureReason_SANDBOX_NOT_FOUND, "pod is not this Sandbox's pod")
	case sandboxbinding.Unclaimed:
		return nil, node, refuse(codes.FailedPrecondition, identityv1.FailureReason_SANDBOX_NOT_CLAIMED, "Sandbox is not claimed")
	default: // Ambiguous, and any state added later.
		return nil, node, refuse(codes.FailedPrecondition, identityv1.FailureReason_BINDING_AMBIGUOUS, "Sandbox binding is ambiguous")
	}
	// 12: an allowed RuntimeClass (P5.10). Admission (boxe-sandbox-pod)
	// refuses such a pod; this holds if the policy is missing or bypassed.
	if !sandboxpod.RuntimeClassAllowed(pod, s.runtimeClasses) {
		return nil, node, refuse(codes.PermissionDenied, identityv1.FailureReason_RUNTIME_CLASS_NOT_ALLOWED,
			"pod runs under RuntimeClass %q, not one of the install's sandboxRuntimeClasses", sandboxpod.RuntimeClass(pod))
	}
	// 12b: not in a system namespace (Q212). boxe-sandbox-pod does not
	// police kube-system or the install namespace, so no Sandbox may run
	// there at all.
	if sandboxpod.InSystemNamespace(pod) {
		return nil, node, refuse(codes.PermissionDenied, identityv1.FailureReason_SANDBOX_IN_SYSTEM_NAMESPACE,
			"pod is in %s, where no Sandbox may run", pod.Namespace)
	}
	// 13: sign.
	resp, r := s.sign(b, key)
	return resp, node, r
}

// caller runs checks 1 and 2 and returns the caller's node name.
func (s *Server) caller(ctx context.Context) (string, *refusal) {
	notNode := refuse(codes.PermissionDenied, identityv1.FailureReason_CALLER_NOT_NODE_AGENT, "caller is not boxe-node")
	p, ok := peer.FromContext(ctx)
	if !ok {
		return "", notNode
	}
	info, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(info.State.PeerCertificates) == 0 {
		return "", notNode
	}
	leaf := info.State.PeerCertificates[0]
	if len(leaf.URIs) != 1 {
		return "", notNode
	}
	id, err := spiffeid.Parse(leaf.URIs[0].String())
	if err != nil || id != s.nodeAgent {
		return "", notNode
	}
	pid, err := boxex509.ComponentPodIdentityFromCertificate(leaf)
	if err != nil {
		return "", refuse(codes.Unauthenticated, identityv1.FailureReason_CALLER_IDENTITY_MISSING, "caller certificate has no usable pod identity")
	}
	return pid.NodeName, nil
}

func validateRequest(req *identityv1.MintSandboxCertificateRequest) *refusal {
	bad := func(what string) *refusal {
		return refuse(codes.InvalidArgument, identityv1.FailureReason_REQUEST_INVALID, "%s", what)
	}
	if req == nil {
		return bad("empty request")
	}
	if len(validation.IsDNS1123Label(req.PodNamespace)) != 0 {
		return bad("pod_namespace is not a DNS-1123 label")
	}
	if len(validation.IsDNS1123Subdomain(req.PodName)) != 0 {
		return bad("pod_name is not a DNS-1123 subdomain")
	}
	if !validUID(req.PodUid) {
		return bad("pod_uid is not a Kubernetes UID")
	}
	if len(req.CertificateSigningRequest) == 0 {
		return bad("certificate_signing_request is empty")
	}
	if len(req.CertificateSigningRequest) > MaxCSRBytes {
		return bad("certificate_signing_request is larger than 4096 bytes")
	}
	return nil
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

// sign issues the leaf for binding b and key, then checks the result against
// the profile's verifier rules before returning it.
func (s *Server) sign(b sandboxbinding.Binding, key *ecdsa.PublicKey) (*identityv1.MintSandboxCertificateResponse, *refusal) {
	failed := func(format string, args ...any) *refusal {
		slog.Error("signing Sandbox Certificate", "err", fmt.Sprintf(format, args...))
		return refuse(codes.Internal, identityv1.FailureReason_SIGNING_FAILED, "signing failed")
	}
	var pool *localca.Pool
	if s.pools != nil {
		pool = s.pools.Current()
	}
	if pool == nil {
		return nil, refuse(codes.Unavailable, identityv1.FailureReason_DEPENDENCY_UNAVAILABLE, "Sandbox CA not loaded")
	}
	ca, err := pool.Active()
	if err != nil {
		return nil, refuse(codes.Unavailable, identityv1.FailureReason_DEPENDENCY_UNAVAILABLE, "Sandbox CA not loaded")
	}
	want, err := sandboxcert.FromBinding(b)
	if err != nil {
		return nil, failed("identity: %v", err)
	}
	id, err := want.SPIFFEID(s.trustDomain)
	if err != nil {
		return nil, failed("SPIFFE ID: %v", err)
	}
	ext, err := want.Extension()
	if err != nil {
		return nil, failed("extension: %v", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, failed("serial: %v", err)
	}
	skid, err := keyID(key)
	if err != nil {
		return nil, failed("key identifier: %v", err)
	}
	now := s.now().UTC().Truncate(time.Second)
	notBefore, notAfter := now.Add(-Backdate), now.Add(s.lifetime)
	if notAfter.After(ca.RootCertificate.NotAfter) {
		return nil, failed("Sandbox CA %q expires at %s, before the leaf would", ca.ID, ca.RootCertificate.NotAfter)
	}
	if len(ca.RootCertificate.SubjectKeyId) == 0 {
		return nil, failed("Sandbox CA %q has no subject key identifier", ca.ID)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		SignatureAlgorithm:    x509.ECDSAWithSHA256,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		URIs:                  []*url.URL{id.URL()},
		BasicConstraintsValid: true,
		IsCA:                  false,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SubjectKeyId:          skid,
		ExtraExtensions:       []pkix.Extension{ext},
	}
	chainDER, err := pool.CreateCertificate(tmpl, key)
	if err != nil {
		return nil, failed("%v", err)
	}
	// Check what was signed against the verifier rules, as P1.9 will.
	chain := make([]*x509.Certificate, 0, len(chainDER))
	for _, der := range chainDER {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, failed("parsing issued certificate: %v", err)
		}
		chain = append(chain, c)
	}
	roots := x509.NewCertPool()
	for _, r := range pool.TrustAnchors() {
		roots.AddCert(r)
	}
	v, err := sandboxcert.Verify(chain, roots, s.trustDomain, now)
	if err != nil || v.Identity != want || !key.Equal(chain[0].PublicKey) {
		return nil, failed("issued certificate fails verification: %v", err)
	}
	leaf := chain[0]
	window := leaf.NotAfter.Sub(leaf.NotBefore)
	return &identityv1.MintSandboxCertificateResponse{
		CertificateChain: chainDER,
		Identity: &identityv1.SandboxIdentity{
			SpiffeId:    v.SPIFFEID.String(),
			Namespace:   v.Identity.Namespace,
			SandboxName: v.Identity.SandboxName,
			SandboxUid:  v.Identity.SandboxUID,
			PodUid:      v.Identity.PodUID,
			ClaimName:   v.Identity.ClaimName,
			ClaimUid:    v.Identity.ClaimUID,
		},
		NotBefore:    timestamppb.New(leaf.NotBefore),
		NotAfter:     timestamppb.New(leaf.NotAfter),
		RefreshAfter: timestamppb.New(leaf.NotBefore.Add(window * 9 / 10)),
	}, nil
}

// randomSerial returns 16 CSPRNG bytes with the top bit cleared, as a
// positive, non-zero integer.
func randomSerial() (*big.Int, error) {
	for {
		b := make([]byte, 16)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		b[0] &= 0x7f
		if n := new(big.Int).SetBytes(b); n.Sign() > 0 {
			return n, nil
		}
	}
}

// keyID is the RFC 5280 section 4.2.1.2 method (1) key identifier: the SHA-1
// of the subjectPublicKey bit string.
func keyID(key *ecdsa.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return nil, err
	}
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &spki); err != nil {
		return nil, err
	}
	sum := sha1.Sum(spki.PublicKey.Bytes) //nolint:gosec // see import
	return sum[:], nil
}
