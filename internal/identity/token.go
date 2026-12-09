package identity

import (
	"context"
	"log/slog"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/protobuf/types/known/timestamppb"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"

	identityv1 "github.com/boxeai/boxe/api/proto/boxe/identity/v1"
	"github.com/boxeai/boxe/internal/sandboxbinding"
	"github.com/boxeai/boxe/internal/sandboxpod"
	"github.com/boxeai/boxe/internal/sandboxtoken"
	"github.com/boxeai/boxe/internal/spiffeid"
)

// TokenMinterServiceAccounts are the service accounts, in the install
// namespace, whose component identities may call MintSandboxToken: the
// Egress Gateway and the aws Credential Provider. Fixed in code, not a flag,
// so an install cannot widen it by configuration.
var TokenMinterServiceAccounts = []string{"boxe-egress", "boxe-credprovider-aws"}

// TokenKeySource yields the current token signing key pool, or nil when none
// is loaded. *sandboxtoken.SecretWatcher is one.
type TokenKeySource interface {
	Current() *sandboxtoken.Pool
}

// EnableTokens makes the server mint Sandbox Tokens for issuer from keys.
// Until it is called every MintSandboxToken from an allowed caller is
// refused with UNAVAILABLE / DEPENDENCY_UNAVAILABLE.
func (s *Server) EnableTokens(issuer string, keys TokenKeySource) error {
	if err := sandboxtoken.ValidateIssuer(issuer); err != nil {
		return err
	}
	s.issuer, s.tokenKeys = issuer, keys
	return nil
}

// MintSandboxToken runs the checks of docs/dev/contracts/sandbox-token.md in
// order and signs on success.
func (s *Server) MintSandboxToken(ctx context.Context, req *identityv1.MintSandboxTokenRequest) (*identityv1.MintSandboxTokenResponse, error) {
	resp, caller, r := s.mintToken(ctx, req)
	log := slog.With("namespace", req.GetNamespace(), "sandbox_name", req.GetSandboxName(), "sandbox_uid", req.GetSandboxUid(),
		"audience", req.GetAudience(), "caller", caller)
	if r != nil {
		log.Info("refused Sandbox Token", "code", r.code.String(), "reason", r.reason.String(), "detail", r.msg)
		return nil, r.statusWith(map[string]string{
			"namespace":    req.GetNamespace(),
			"sandbox_name": req.GetSandboxName(),
		})
	}
	// Never the token itself.
	log.Info("issued Sandbox Token", "spiffe_id", resp.Identity.SpiffeId, "kid", resp.KeyId,
		"expire_time", resp.ExpireTime.AsTime().Format(time.RFC3339))
	return resp, nil
}

func (s *Server) mintToken(ctx context.Context, req *identityv1.MintSandboxTokenRequest) (*identityv1.MintSandboxTokenResponse, string, *refusal) {
	// 1: the caller.
	caller, r := s.tokenCaller(ctx)
	if r != nil {
		return nil, caller, r
	}
	// 2: the request's fields.
	if r := validateTokenRequest(req); r != nil {
		return nil, caller, r
	}
	getCtx, cancel := context.WithTimeout(ctx, apiTimeout)
	defer cancel()
	// 3: the live Sandbox.
	sbx, err := s.sandboxes.Resource(SandboxGVR).Namespace(req.Namespace).Get(getCtx, req.SandboxName, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		return nil, caller, refuse(codes.NotFound, identityv1.FailureReason_SANDBOX_NOT_FOUND, "Sandbox not found")
	case err != nil:
		slog.Error("reading Sandbox", "namespace", req.Namespace, "sandbox", req.SandboxName, "err", err)
		return nil, caller, refuse(codes.Unavailable, identityv1.FailureReason_DEPENDENCY_UNAVAILABLE, "cannot read the Sandbox")
	}
	// 4: the same Sandbox the caller knows, not a re-created one.
	if string(sbx.UID) != req.SandboxUid {
		return nil, caller, refuse(codes.Aborted, identityv1.FailureReason_SANDBOX_UID_MISMATCH, "Sandbox UID does not match the live Sandbox")
	}
	// 5: its pod, which has the Sandbox's name.
	pod, err := s.pods.CoreV1().Pods(req.Namespace).Get(getCtx, req.SandboxName, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		return nil, caller, refuse(codes.NotFound, identityv1.FailureReason_POD_NOT_FOUND, "Sandbox has no pod")
	case err != nil:
		slog.Error("reading pod", "namespace", req.Namespace, "pod", req.SandboxName, "err", err)
		return nil, caller, refuse(codes.Unavailable, identityv1.FailureReason_DEPENDENCY_UNAVAILABLE, "cannot read the pod")
	}
	// 6: running. Stricter than the binding's "active", which admits Pending.
	if pod.DeletionTimestamp != nil || pod.Status.Phase != corev1.PodRunning {
		return nil, caller, refuse(codes.FailedPrecondition, identityv1.FailureReason_POD_NOT_RUNNING, "Sandbox's pod is not running")
	}
	// 7: the binding: Claimed.
	b := sandboxbinding.Compute(pod, &sbx.ObjectMeta, s.trustDomain)
	switch b.State {
	case sandboxbinding.Claimed:
	case sandboxbinding.NotSandbox:
		return nil, caller, refuse(codes.NotFound, identityv1.FailureReason_SANDBOX_NOT_FOUND, "pod is not this Sandbox's pod")
	case sandboxbinding.Unclaimed:
		return nil, caller, refuse(codes.FailedPrecondition, identityv1.FailureReason_SANDBOX_NOT_CLAIMED, "Sandbox is not claimed")
	default:
		return nil, caller, refuse(codes.FailedPrecondition, identityv1.FailureReason_BINDING_AMBIGUOUS, "Sandbox binding is ambiguous")
	}
	// 8: an allowed RuntimeClass.
	if !sandboxpod.RuntimeClassAllowed(pod, s.runtimeClasses) {
		return nil, caller, refuse(codes.PermissionDenied, identityv1.FailureReason_RUNTIME_CLASS_NOT_ALLOWED,
			"pod runs under RuntimeClass %q, not one of the install's sandboxRuntimeClasses", sandboxpod.RuntimeClass(pod))
	}
	// 9: not in a system namespace.
	if sandboxpod.InSystemNamespace(pod) {
		return nil, caller, refuse(codes.PermissionDenied, identityv1.FailureReason_SANDBOX_IN_SYSTEM_NAMESPACE,
			"pod is in %s, where no Sandbox may run", pod.Namespace)
	}
	// 10: sign.
	resp, r := s.signToken(b, req)
	return resp, caller, r
}

// tokenCaller runs check 1 and returns the caller's SPIFFE ID.
func (s *Server) tokenCaller(ctx context.Context) (string, *refusal) {
	denied := func(id string) (string, *refusal) {
		return id, refuse(codes.PermissionDenied, identityv1.FailureReason_CALLER_NOT_TOKEN_MINTER, "caller may not mint Sandbox Tokens")
	}
	p, ok := peer.FromContext(ctx)
	if !ok {
		return denied("")
	}
	info, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(info.State.PeerCertificates) == 0 {
		return denied("")
	}
	leaf := info.State.PeerCertificates[0]
	if len(leaf.URIs) != 1 {
		return denied("")
	}
	id, err := spiffeid.Parse(leaf.URIs[0].String())
	if err != nil {
		return denied("")
	}
	for _, m := range s.tokenMinters {
		if id == m {
			return id.String(), nil
		}
	}
	return denied(id.String())
}

func validateTokenRequest(req *identityv1.MintSandboxTokenRequest) *refusal {
	bad := func(what string) *refusal {
		return refuse(codes.InvalidArgument, identityv1.FailureReason_REQUEST_INVALID, "%s", what)
	}
	if req == nil {
		return bad("empty request")
	}
	if len(validation.IsDNS1123Label(req.Namespace)) != 0 {
		return bad("namespace is not a DNS-1123 label")
	}
	if len(validation.IsDNS1123Subdomain(req.SandboxName)) != 0 {
		return bad("sandbox_name is not a DNS-1123 subdomain")
	}
	if !validUID(req.SandboxUid) {
		return bad("sandbox_uid is not a Kubernetes UID")
	}
	if !validAudience(req.Audience) {
		return bad("audience must be 1 to 256 bytes of printable ASCII without spaces")
	}
	if req.ExpirationSeconds < int64(sandboxtoken.MinLifetime/time.Second) || req.ExpirationSeconds > int64(sandboxtoken.MaxLifetime/time.Second) {
		return bad("expiration_seconds must be 300 to 3600")
	}
	return nil
}

func validAudience(a string) bool {
	if len(a) == 0 || len(a) > sandboxtoken.MaxAudienceBytes {
		return false
	}
	for i := 0; i < len(a); i++ {
		if a[i] < 0x21 || a[i] > 0x7e {
			return false
		}
	}
	return true
}

// signToken signs the token for binding b, then verifies it with the pool's
// published keys before returning it.
func (s *Server) signToken(b sandboxbinding.Binding, req *identityv1.MintSandboxTokenRequest) (*identityv1.MintSandboxTokenResponse, *refusal) {
	failed := func(msg string, err error) *refusal {
		slog.Error("signing Sandbox Token", "detail", msg, "err", err)
		return refuse(codes.Internal, identityv1.FailureReason_SIGNING_FAILED, "signing failed")
	}
	var pool *sandboxtoken.Pool
	if s.tokenKeys != nil {
		pool = s.tokenKeys.Current()
	}
	if pool == nil || s.issuer == "" {
		return nil, refuse(codes.Unavailable, identityv1.FailureReason_DEPENDENCY_UNAVAILABLE, "token signing keys not loaded")
	}
	if _, err := pool.ActiveKey(); err != nil {
		return nil, refuse(codes.Unavailable, identityv1.FailureReason_DEPENDENCY_UNAVAILABLE, "token signing keys not loaded")
	}
	if string(b.SandboxUID) != req.SandboxUid || b.SPIFFEID == "" {
		return nil, failed("binding does not match the request", nil)
	}
	now := s.now()
	claims, err := sandboxtoken.NewClaims(s.issuer, b.SPIFFEID, req.Audience, sandboxtoken.SandboxClaim{
		Namespace: b.Namespace, SandboxName: b.SandboxName, SandboxUID: string(b.SandboxUID),
		ClaimName: b.ClaimName, ClaimUID: string(b.ClaimUID),
	}, now, time.Duration(req.ExpirationSeconds)*time.Second)
	if err != nil {
		return nil, failed("claims", err)
	}
	token, kid, err := pool.Sign(claims)
	if err != nil {
		return nil, failed("sign", err)
	}
	got, err := sandboxtoken.Verify(token, pool.PublicKeys(), s.issuer, req.Audience, now)
	if err != nil || got.Subject != b.SPIFFEID || got.Sandbox.SandboxUID != string(b.SandboxUID) {
		return nil, failed("issued token fails verification", err)
	}
	return &identityv1.MintSandboxTokenResponse{
		Token: token,
		Identity: &identityv1.SandboxIdentity{
			SpiffeId: b.SPIFFEID, Namespace: b.Namespace, SandboxName: b.SandboxName, SandboxUid: string(b.SandboxUID),
			PodUid: string(b.PodUID), ClaimName: b.ClaimName, ClaimUid: string(b.ClaimUID),
		},
		IssuedAt:   timestamppb.New(claims.IssuedAt),
		ExpireTime: timestamppb.New(claims.Expiry),
		KeyId:      kid,
	}, nil
}
