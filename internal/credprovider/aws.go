package credprovider

import (
	"context"
	"errors"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/kubernetes"

	credproviderv1 "github.com/samueltorres/boxe/api/proto/boxe/credprovider/v1"
	identityv1 "github.com/samueltorres/boxe/api/proto/boxe/identity/v1"
	"github.com/samueltorres/boxe/internal/spiffeid"
)

const (
	// STSAudience is the only audience the aws provider asks Sandbox Tokens
	// for (decision D29: one audience, a single string).
	STSAudience = "sts.amazonaws.com"

	// StaticAccessKeyIDKey and StaticSecretAccessKeyKey are the Secret data
	// keys of an aws_static_key reference.
	// DECISION(P3.3): fixed key names (the AWS environment variable names),
	// not chosen by the reference, and no session token: static keys are for
	// S3-compatible stores, and a reference that names arbitrary keys would
	// widen what a policy can pull out of a labelled Secret.
	StaticAccessKeyIDKey     = "AWS_ACCESS_KEY_ID"
	StaticSecretAccessKeyKey = "AWS_SECRET_ACCESS_KEY"

	// IdentityErrorDomain is boxe-identity's ErrorInfo domain.
	IdentityErrorDomain = "identity.boxe.dev"
)

// AWSFetchBound is the aws provider's default bound on one fetch (token,
// then STS). The gateway's FetchAWSCredentials deadline must be strictly
// above it (and at most 4.5 s inside its 5 s ext_proc timeout, D53), so the
// gateway sees the provider's own refusal rather than its own timeout.
const AWSFetchBound = 4 * time.Second

// AWSConfig tunes the aws provider. Zero values take the defaults.
type AWSConfig struct {
	// TokenLifetime is the Sandbox Token's expiration_seconds: it only has to
	// outlive the STS call. Default 10 minutes (300 to 3600 seconds).
	TokenLifetime time.Duration
	// RefreshBefore: cached role credentials are served only while they have
	// longer than this left; then the next call fetches new ones. Default 5
	// minutes.
	RefreshBefore time.Duration
	// MinValidity: credentials (fresh from STS) with less than this left are
	// not served at all. Default 1 minute.
	MinValidity time.Duration
	// CallTimeout bounds one fetch (token, then STS). It must be strictly
	// below the gateway's credential-call deadline, which is itself at most
	// 4.5 s inside the 5 s ext_proc timeout (P2.4, D53). Default 4 seconds.
	CallTimeout time.Duration
	// MaxCacheEntries caps the cache; beyond it, new credentials are served
	// but not cached. Default 10000.
	MaxCacheEntries int
	// Now is the clock, for tests.
	Now func() time.Time
}

func (c *AWSConfig) defaults() {
	if c.TokenLifetime == 0 {
		c.TokenLifetime = 10 * time.Minute
	}
	if c.RefreshBefore == 0 {
		c.RefreshBefore = 5 * time.Minute
	}
	if c.MinValidity == 0 {
		c.MinValidity = time.Minute
	}
	if c.CallTimeout == 0 {
		c.CallTimeout = AWSFetchBound
	}
	if c.MaxCacheEntries == 0 {
		c.MaxCacheEntries = 10000
	}
	if c.Now == nil {
		c.Now = time.Now
	}
}

// TokenMinter is the MintSandboxToken half of identityv1.IdentityServiceClient.
type TokenMinter interface {
	MintSandboxToken(ctx context.Context, in *identityv1.MintSandboxTokenRequest, opts ...grpc.CallOption) (*identityv1.MintSandboxTokenResponse, error)
}

// AWSServer implements FetchAWSCredentials (docs/contracts/credential-provider.md):
// role references through a Sandbox Token and AssumeRoleWithWebIdentity,
// static keys from a labelled Secret in the Sandbox's own namespace.
type AWSServer struct {
	credproviderv1.UnimplementedCredentialProviderServiceServer

	trustDomain string
	gateway     spiffeid.ID
	client      kubernetes.Interface
	minter      TokenMinter
	sts         STS
	cfg         AWSConfig
	readTimeout time.Duration
	log         *slog.Logger

	flights singleflight.Group
	mu      sync.Mutex
	cache   map[cacheKey]*cacheEntry
}

// cacheKey is (Sandbox UID, role ARN), as the plan requires. A re-created
// Sandbox has a new UID, so it never finds its predecessor's entry.
type cacheKey struct{ sandboxUID, roleARN string }

// cacheEntry also records whom the credentials were obtained for; a lookup
// that differs in any of them discards the entry.
type cacheEntry struct {
	spiffeID, namespace, sandboxName string
	creds                            AWSCredentials
}

// NewAWSServer returns the aws provider for trustDomain, answering only the
// Egress Gateway of installNamespace. client must be a direct API client.
func NewAWSServer(trustDomain, installNamespace string, client kubernetes.Interface, minter TokenMinter, sts STS, cfg AWSConfig, log *slog.Logger) (*AWSServer, error) {
	gw, err := GatewayID(trustDomain, installNamespace)
	if err != nil {
		return nil, err
	}
	if minter == nil || sts == nil {
		return nil, errors.New("aws provider needs a token minter and an STS client")
	}
	cfg.defaults()
	if s := int64(cfg.TokenLifetime / time.Second); s < 300 || s > 3600 {
		return nil, errors.New("token lifetime outside 300 to 3600 seconds")
	}
	if log == nil {
		log = slog.Default()
	}
	return &AWSServer{trustDomain: trustDomain, gateway: gw, client: client, minter: minter, sts: sts, cfg: cfg,
		readTimeout: DefaultReadTimeout, log: log, cache: map[cacheKey]*cacheEntry{}}, nil
}

// FetchCredential is not served here: after the caller check, every request
// is refused as REFERENCE_UNSUPPORTED.
func (s *AWSServer) FetchCredential(ctx context.Context, req *credproviderv1.FetchCredentialRequest) (*credproviderv1.FetchCredentialResponse, error) {
	r := callerIs(ctx, s.gateway)
	if r == nil {
		r = Refuse(credproviderv1.FailureReason_REFERENCE_UNSUPPORTED, "this provider serves only FetchAWSCredentials")
	}
	return nil, r.Status(req.GetReference().GetSecretKey())
}

// FetchAWSCredentials runs the contract's checks in order and serves on
// success. Only references, identities and outcomes are logged.
func (s *AWSServer) FetchAWSCredentials(ctx context.Context, req *credproviderv1.FetchAWSCredentialsRequest) (*credproviderv1.FetchAWSCredentialsResponse, error) {
	ref := req.GetReference()
	creds, source, r := s.fetch(ctx, req)
	log := s.log.With("sandbox_spiffe_id", req.GetSandboxSpiffeId(), "sandbox_name", req.GetSandboxName(),
		"sandbox_uid", req.GetSandboxUid(), "role_arn", ref.GetAwsRole().GetRoleArn(),
		"secret_namespace", ref.GetAwsStaticKey().GetNamespace(), "secret_name", ref.GetAwsStaticKey().GetName())
	if r != nil {
		log.Info("refused credential", "code", r.Code.String(), "reason", r.Reason.String(), "detail", r.Msg)
		return nil, r.AWSStatus(ref)
	}
	resp := &credproviderv1.FetchAWSCredentialsResponse{
		AccessKeyId: creds.AccessKeyID, SecretAccessKey: creds.SecretAccessKey, SessionToken: creds.SessionToken,
	}
	if !creds.Expiration.IsZero() {
		resp.ExpireTime = timestamppb.New(creds.Expiration)
		log = log.With("expire_time", creds.Expiration.UTC().Format(time.RFC3339))
	}
	log.Info("served credential", "source", source)
	return resp, nil
}

var (
	roleARNRe     = regexp.MustCompile(`^arn:aws(-[a-z]+)*:iam::[0-9]{12}:role(/[A-Za-z0-9+=,.@_-]+)+$`)
	sandboxUIDRe  = regexp.MustCompile(`^[A-Za-z0-9-]{1,128}$`)
	sessionNameRe = regexp.MustCompile(`^[A-Za-z0-9+=,.@_-]{2,64}$`)
	// Static keys (decision D37): letters, digits, '_' and '-', as AWS's own
	// IAM pattern and S3-compatible stores allow; none of them can change the
	// structure of a SigV4 Credential= field. STS-issued IDs are checked
	// against the same pattern.
	accessKeyIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
)

// checkRoleARN validates an IAM role ARN: the shape, at most 2048
// characters, a role name of at most 64.
func checkRoleARN(arn string) bool {
	if len(arn) > 2048 || !roleARNRe.MatchString(arn) {
		return false
	}
	return len(arn[strings.LastIndexByte(arn, '/')+1:]) <= 64
}

func (s *AWSServer) fetch(ctx context.Context, req *credproviderv1.FetchAWSCredentialsRequest) (AWSCredentials, string, *Refusal) {
	// 1: the caller is the Egress Gateway. Nothing else is looked at first.
	if r := callerIs(ctx, s.gateway); r != nil {
		return AWSCredentials{}, "", r
	}
	// 2: the reference.
	ref := req.GetReference()
	if ref == nil || ref.GetKind() == nil {
		return AWSCredentials{}, "", Refuse(credproviderv1.FailureReason_REQUEST_INVALID, "reference is missing")
	}
	role, static := ref.GetAwsRole(), ref.GetAwsStaticKey()
	switch {
	case role != nil:
		if !checkRoleARN(role.GetRoleArn()) {
			return AWSCredentials{}, "", Refuse(credproviderv1.FailureReason_REQUEST_INVALID, "role_arn is not an IAM role ARN")
		}
	case static != nil:
		if len(validation.IsDNS1123Label(static.GetNamespace())) != 0 {
			return AWSCredentials{}, "", Refuse(credproviderv1.FailureReason_REQUEST_INVALID, "reference namespace is not a DNS-1123 label")
		}
		if len(validation.IsDNS1123Subdomain(static.GetName())) != 0 {
			return AWSCredentials{}, "", Refuse(credproviderv1.FailureReason_REQUEST_INVALID, "reference name is not a DNS-1123 subdomain")
		}
	default:
		return AWSCredentials{}, "", Refuse(credproviderv1.FailureReason_REFERENCE_UNSUPPORTED, "this provider serves only aws_role and aws_static_key references")
	}
	// 3: the Sandbox identity.
	sbxNS, kind, idName, err := SandboxIDName(s.trustDomain, req.GetSandboxSpiffeId())
	if err != nil {
		return AWSCredentials{}, "", Refuse(credproviderv1.FailureReason_SANDBOX_ID_INVALID, "sandbox_spiffe_id: %v", err)
	}
	if static != nil {
		return s.static(ctx, static, sbxNS)
	}
	if len(validation.IsDNS1123Subdomain(req.GetSandboxName())) != 0 {
		return AWSCredentials{}, "", Refuse(credproviderv1.FailureReason_SANDBOX_ID_INVALID, "sandbox_name is not a DNS-1123 subdomain")
	}
	if !sandboxUIDRe.MatchString(req.GetSandboxUid()) {
		return AWSCredentials{}, "", Refuse(credproviderv1.FailureReason_SANDBOX_ID_INVALID, "sandbox_uid is not 1 to 128 characters of [A-Za-z0-9-]")
	}
	// A Direct Sandbox's SPIFFE ID names the Sandbox itself.
	if kind == "direct" && idName != req.GetSandboxName() {
		return AWSCredentials{}, "", Refuse(credproviderv1.FailureReason_SANDBOX_MISMATCH,
			"sandbox_name %q is not the Direct Sandbox %q of sandbox_spiffe_id", req.GetSandboxName(), idName)
	}
	// 4: the session name is the identity name (the claim's name, or a Direct
	// Sandbox's own name: the last segment of the SPIFFE ID), so CloudTrail
	// shows the name people know rather than a warm pool's generated one
	// (decision D36). One that is not a valid RoleSessionName (2 to 64
	// characters) is refused, not truncated: a truncated name could equal
	// another claim's real name.
	if !sessionNameRe.MatchString(idName) {
		return AWSCredentials{}, "", Refuse(credproviderv1.FailureReason_SESSION_NAME_INVALID,
			"identity name %q is not a valid STS RoleSessionName (2 to 64 characters)", idName)
	}
	return s.role(ctx, role.GetRoleArn(), req.GetSandboxSpiffeId(), sbxNS, req.GetSandboxName(), req.GetSandboxUid())
}

// role serves role credentials from the cache, or obtains new ones.
func (s *AWSServer) role(ctx context.Context, roleARN, spiffeID, ns, name, uid string) (AWSCredentials, string, *Refusal) {
	key := cacheKey{sandboxUID: uid, roleARN: roleARN}
	if c, ok := s.lookup(key, spiffeID, ns, name); ok {
		return c, "cache", nil
	}
	// One fetch per Sandbox, role and identity at a time; callers asking
	// for the same share its result. It runs on its own deadline so one
	// caller giving up does not fail the others.
	flight := strings.Join([]string{uid, roleARN, spiffeID, name}, "\x00")
	ch := s.flights.DoChan(flight, func() (any, error) {
		// A flight that just finished may have stored them.
		if c, ok := s.lookup(key, spiffeID, ns, name); ok {
			return c, nil
		}
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.cfg.CallTimeout)
		defer cancel()
		c, r := s.assume(fctx, roleARN, spiffeID, ns, name, uid)
		if r != nil {
			return nil, r
		}
		s.store(key, &cacheEntry{spiffeID: spiffeID, namespace: ns, sandboxName: name, creds: c})
		return c, nil
	})
	select {
	case res := <-ch:
		if res.Err != nil {
			var r *Refusal
			if errors.As(res.Err, &r) {
				return AWSCredentials{}, "", r
			}
			return AWSCredentials{}, "", Refuse(credproviderv1.FailureReason_DEPENDENCY_UNAVAILABLE, "fetching role credentials failed")
		}
		return res.Val.(AWSCredentials), "sts", nil
	case <-ctx.Done():
		return AWSCredentials{}, "", Refuse(credproviderv1.FailureReason_DEPENDENCY_TIMEOUT, "fetching role credentials timed out")
	}
}

// lookup returns cached credentials with longer than RefreshBefore left,
// obtained for exactly this Sandbox. An entry that is due for refresh, or
// that was obtained for another SPIFFE ID or name under the same UID, is
// dropped.
//
// DECISION(P3.3): credentials inside the refresh margin are dropped, and a
// failed refresh denies rather than serving them until they expire: a refusal
// may be the trust policy no longer admitting the Sandbox, which must take
// effect.
func (s *AWSServer) lookup(key cacheKey, spiffeID, ns, name string) (AWSCredentials, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.cache[key]
	if !ok {
		return AWSCredentials{}, false
	}
	if e.spiffeID != spiffeID || e.namespace != ns || e.sandboxName != name ||
		e.creds.validFor(s.cfg.Now()) <= s.cfg.RefreshBefore {
		delete(s.cache, key)
		return AWSCredentials{}, false
	}
	return e.creds, true
}

func (s *AWSServer) store(key cacheKey, e *cacheEntry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e.creds.validFor(s.cfg.Now()) <= s.cfg.RefreshBefore {
		return // would never be served from the cache
	}
	if len(s.cache) >= s.cfg.MaxCacheEntries {
		s.sweepLocked()
		if len(s.cache) >= s.cfg.MaxCacheEntries {
			return
		}
	}
	s.cache[key] = e
}

// sweepLocked drops every entry due for refresh.
func (s *AWSServer) sweepLocked() {
	now := s.cfg.Now()
	for k, e := range s.cache {
		if e.creds.validFor(now) <= s.cfg.RefreshBefore {
			delete(s.cache, k)
		}
	}
}

// forgetUID drops every cached entry for a Sandbox UID.
func (s *AWSServer) forgetUID(uid string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k := range s.cache {
		if k.sandboxUID == uid {
			delete(s.cache, k)
		}
	}
}

// Sweep drops expired entries; the command calls it periodically.
func (s *AWSServer) Sweep() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked()
}

// CacheLen is the number of cached entries.
func (s *AWSServer) CacheLen() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.cache)
}

// mintBackoff are the waits before the second and third mint attempts on an
// UNAVAILABLE refusal (decision D33: deny and retry with backoff).
var mintBackoff = []time.Duration{200 * time.Millisecond, 600 * time.Millisecond}

// assume mints a Sandbox Token, checks it names this Sandbox, and exchanges
// it for role credentials. The token is dropped when this returns.
func (s *AWSServer) assume(ctx context.Context, roleARN, spiffeID, ns, name, uid string) (AWSCredentials, *Refusal) {
	mreq := &identityv1.MintSandboxTokenRequest{
		Namespace: ns, SandboxName: name, SandboxUid: uid,
		Audience: STSAudience, ExpirationSeconds: int64(s.cfg.TokenLifetime / time.Second),
	}
	var tok *identityv1.MintSandboxTokenResponse
	var err error
	for attempt := 0; ; attempt++ {
		tok, err = s.minter.MintSandboxToken(ctx, mreq)
		if err == nil || status.Code(err) != codes.Unavailable || attempt >= len(mintBackoff) {
			break
		}
		select {
		case <-time.After(mintBackoff[attempt]):
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
	}
	if err != nil {
		return AWSCredentials{}, s.mintRefusal(err, uid)
	}
	id := tok.GetIdentity()
	if id.GetSpiffeId() != spiffeID || id.GetSandboxUid() != uid || id.GetSandboxName() != name || id.GetNamespace() != ns {
		// The live Sandbox by this name and UID is not the one the gateway
		// saw (for example the claim changed). Discard the token.
		s.forgetUID(uid)
		return AWSCredentials{}, Refuse(credproviderv1.FailureReason_SANDBOX_MISMATCH,
			"the identity service names this Sandbox %s, not %s", id.GetSpiffeId(), spiffeID)
	}
	// The session name is the identity name (D36), checked in fetch.
	_, _, sessionName, err := SandboxIDName(s.trustDomain, spiffeID)
	if err != nil {
		return AWSCredentials{}, Refuse(credproviderv1.FailureReason_SANDBOX_MISMATCH, "sandbox_spiffe_id: %v", err)
	}
	res, err := s.sts.AssumeRoleWithWebIdentity(ctx, roleARN, sessionName, tok.GetToken())
	tok.Token = ""
	if err != nil {
		var se *STSError
		switch {
		case errors.As(err, &se) && !se.Transient():
			return AWSCredentials{}, Refuse(credproviderv1.FailureReason_ROLE_DENIED, "STS refused role %s: %s: %s", roleARN, se.Code, se.Message)
		case errors.As(err, &se):
			return AWSCredentials{}, Refuse(credproviderv1.FailureReason_DEPENDENCY_UNAVAILABLE, "STS unavailable for role %s: %s", roleARN, se.Code)
		case errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded):
			return AWSCredentials{}, Refuse(credproviderv1.FailureReason_DEPENDENCY_TIMEOUT, "STS did not answer in time")
		default:
			s.log.Error("calling STS", "role_arn", roleARN, "err", err)
			return AWSCredentials{}, Refuse(credproviderv1.FailureReason_DEPENDENCY_UNAVAILABLE, "cannot reach STS")
		}
	}
	c := res.Credentials
	if res.SubjectFromWebIdentityToken != "" && res.SubjectFromWebIdentityToken != spiffeID {
		c.clear()
		return AWSCredentials{}, Refuse(credproviderv1.FailureReason_SANDBOX_MISMATCH, "STS reports subject %s, not %s", res.SubjectFromWebIdentityToken, spiffeID)
	}
	if !accessKeyIDRe.MatchString(c.AccessKeyID) || CheckValue([]byte(c.SecretAccessKey)) != nil || CheckValue([]byte(c.SessionToken)) != nil {
		c.clear()
		return AWSCredentials{}, Refuse(credproviderv1.FailureReason_DEPENDENCY_UNAVAILABLE, "STS returned malformed credentials")
	}
	if c.validFor(s.cfg.Now()) < s.cfg.MinValidity {
		c.clear()
		return AWSCredentials{}, Refuse(credproviderv1.FailureReason_DEPENDENCY_UNAVAILABLE, "STS returned credentials that expire within %s", s.cfg.MinValidity)
	}
	return c, nil
}

// mintRefusal maps a MintSandboxToken refusal. Refusals about the Sandbox
// are FAILED_PRECONDITION (403, asked again on the next call, never cached);
// a stale or missing Sandbox also drops its cached credentials. Everything
// else is the identity service being unavailable to this provider (503).
func (s *AWSServer) mintRefusal(err error, uid string) *Refusal {
	st := status.Convert(err)
	reason := ""
	for _, d := range st.Details() {
		if info, ok := d.(*errdetails.ErrorInfo); ok && info.Domain == IdentityErrorDomain {
			reason = info.Reason
		}
	}
	switch st.Code() {
	case codes.NotFound, codes.Aborted, codes.FailedPrecondition:
		if st.Code() != codes.FailedPrecondition {
			s.forgetUID(uid)
		}
		return Refuse(credproviderv1.FailureReason_SANDBOX_NOT_ELIGIBLE, "the identity service refused a Sandbox Token: %s %s", st.Code(), reason)
	case codes.InvalidArgument:
		return Refuse(credproviderv1.FailureReason_REQUEST_INVALID, "the identity service refused the token request: %s", reason)
	case codes.DeadlineExceeded:
		return Refuse(credproviderv1.FailureReason_DEPENDENCY_TIMEOUT, "the identity service did not answer in time")
	default:
		// PERMISSION_DENIED (this provider is not a minter: a deployment
		// fault), UNAVAILABLE after retries, INTERNAL, transport failures.
		return Refuse(credproviderv1.FailureReason_DEPENDENCY_UNAVAILABLE, "the identity service cannot mint a Sandbox Token: %s %s", st.Code(), reason)
	}
}

// static serves a key pair from a labelled Secret in the Sandbox's own
// namespace, read afresh on every call, by the k8s provider's rules.
func (s *AWSServer) static(ctx context.Context, ref *credproviderv1.AWSStaticKeyReference, sbxNS string) (AWSCredentials, string, *Refusal) {
	// 4: the Team boundary, before anything is read.
	if ref.GetNamespace() != sbxNS {
		return AWSCredentials{}, "", Refuse(credproviderv1.FailureReason_NAMESPACE_MISMATCH,
			"Secret namespace %q is not the Sandbox's namespace %q", ref.GetNamespace(), sbxNS)
	}
	// 5: the live Secret.
	getCtx, cancel := context.WithTimeout(ctx, s.readTimeout)
	defer cancel()
	sec, err := s.client.CoreV1().Secrets(ref.GetNamespace()).Get(getCtx, ref.GetName(), metav1.GetOptions{})
	switch {
	case err == nil:
	case apierrors.IsNotFound(err):
		return AWSCredentials{}, "", Refuse(credproviderv1.FailureReason_SECRET_NOT_FOUND, "Secret %s/%s not found", ref.GetNamespace(), ref.GetName())
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(getCtx.Err(), context.DeadlineExceeded) || apierrors.IsTimeout(err) || apierrors.IsServerTimeout(err):
		return AWSCredentials{}, "", Refuse(credproviderv1.FailureReason_DEPENDENCY_TIMEOUT, "reading Secret %s/%s timed out", ref.GetNamespace(), ref.GetName())
	default:
		s.log.Error("reading Secret", "secret_namespace", ref.GetNamespace(), "secret_name", ref.GetName(), "err", err)
		return AWSCredentials{}, "", Refuse(credproviderv1.FailureReason_DEPENDENCY_UNAVAILABLE, "cannot read Secret %s/%s", ref.GetNamespace(), ref.GetName())
	}
	// 6: the owner offered it.
	if sec.Labels[EnabledLabel] != "true" {
		return AWSCredentials{}, "", Refuse(credproviderv1.FailureReason_SECRET_NOT_ENABLED,
			"Secret %s/%s does not carry label %s=true", ref.GetNamespace(), ref.GetName(), EnabledLabel)
	}
	// 7 to 10: both keys, each value.
	var c AWSCredentials
	for _, k := range []string{StaticAccessKeyIDKey, StaticSecretAccessKeyKey} {
		v, ok := sec.Data[k]
		if !ok {
			return AWSCredentials{}, "", Refuse(credproviderv1.FailureReason_KEY_NOT_FOUND, "Secret %s/%s has no key %q", ref.GetNamespace(), ref.GetName(), k)
		}
		if r := CheckValue(v); r != nil {
			r.Msg = "Secret " + ref.GetNamespace() + "/" + ref.GetName() + " key " + k + ": " + r.Msg
			return AWSCredentials{}, "", r
		}
		if k == StaticAccessKeyIDKey {
			if !accessKeyIDRe.MatchString(string(v)) {
				return AWSCredentials{}, "", Refuse(credproviderv1.FailureReason_VALUE_INVALID,
					"Secret %s/%s key %s: an access key ID is 1 to 128 letters, digits, '_' or '-'", ref.GetNamespace(), ref.GetName(), k)
			}
			c.AccessKeyID = string(v)
		} else {
			c.SecretAccessKey = string(v)
		}
	}
	return c, "secret " + sec.ResourceVersion, nil
}
