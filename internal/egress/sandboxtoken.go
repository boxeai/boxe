package egress

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"sync"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	"golang.org/x/sync/singleflight"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	identityv1 "github.com/samueltorres/boxe/api/proto/boxe/identity/v1"
	"github.com/samueltorres/boxe/internal/ingress"
	"github.com/samueltorres/boxe/internal/policy"
)

// TokenMinter is the MintSandboxToken half of
// identityv1.IdentityServiceClient (docs/dev/contracts/sandbox-token.md):
// boxe-egress is one of the two components allowed to mint.
type TokenMinter interface {
	MintSandboxToken(ctx context.Context, in *identityv1.MintSandboxTokenRequest, opts ...grpc.CallOption) (*identityv1.MintSandboxTokenResponse, error)
}

// Sandbox Token lifetimes for the sandboxToken credential (P4.6).
//
// DECISION(P4.6): tokens live 15 minutes and are reused until 2 minutes
// before they expire. A token is checked by boxe-ingress only when a
// request (an SSE or WebSocket handshake included) arrives, so the margin
// covers clock skew and the trip, not the stream. Shorter than the
// contract's 60-minute maximum because a token cannot be revoked
// (sandbox-token.md): a stolen one, which only a compromised gateway could
// leak, is good for at most 15 minutes, while a Sandbox's tokens cost one
// mint per 13 minutes.
const (
	TokenLifetime    = 15 * time.Minute
	TokenCacheMargin = 2 * time.Minute
)

// defaultTokenCacheEntries caps the token cache; beyond it new tokens are
// used but not cached.
const defaultTokenCacheEntries = 10000

// errNoMinter: the gateway runs without boxe-identity configured; every
// sandboxToken request is refused with 503.
var errNoMinter = status.Error(codes.Unavailable, "no token minter configured")

// identityErrorDomain is the google.rpc.ErrorInfo domain of boxe-identity's
// refusals.
const identityErrorDomain = "identity.boxe.dev"

// Gateway-side Sandbox Token failures in credential.failure, beside
// boxe-identity's FailureReason names.
const (
	failureTokenIdentity = "TOKEN_IDENTITY_MISMATCH"
	failureMinterError   = "MINTER_ERROR"
)

// TokenRequest names the Sandbox a token is minted for, every field from
// the tunnel's verified Sandbox Certificate (as for awsSigV4, D35), and the
// rule's audience.
type TokenRequest struct {
	Namespace, SandboxName, SandboxUID string
	// SPIFFEID and ClaimUID are what the token must name; a token naming
	// anything else is discarded.
	SPIFFEID, ClaimUID string
	Audience           string
	// Lifetime is the token's expiration_seconds, and Margin how long
	// before its expiry a cached token stops being reused. Zero values are
	// the sandboxToken effect's TokenLifetime and TokenCacheMargin; a
	// sandboxJwt sets its rule's lifetime and a third of it (D94).
	Lifetime, Margin time.Duration
}

func (r TokenRequest) lifetime() time.Duration {
	if r.Lifetime > 0 {
		return r.Lifetime
	}
	return TokenLifetime
}

func (r TokenRequest) margin() time.Duration {
	if r.Margin > 0 {
		return r.Margin
	}
	return TokenCacheMargin
}

// JWTRequest is the token request of a sandboxJwt entry for the Sandbox: its
// audience and lifetime, reused until a third of the lifetime is left, as
// Substrate does (D94), so an upstream always gets a token with at least
// that long to live.
func JWTRequest(sbx *EventSandbox, h policy.HeaderEffect) TokenRequest {
	life := time.Duration(h.JWTExpirationSeconds) * time.Second
	return TokenRequest{
		Namespace: sbx.Namespace, SandboxName: sbx.SandboxName, SandboxUID: sbx.SandboxUID,
		SPIFFEID: sbx.SPIFFEID, ClaimUID: sbx.ClaimUID, Audience: h.JWTAudience,
		Lifetime: life, Margin: life / 3,
	}
}

// Token is a minted Sandbox Token. String redacts it.
type Token struct {
	Value  string
	Expire time.Time
}

func (Token) String() string   { return "Token{REDACTED}" }
func (Token) GoString() string { return "Token{REDACTED}" }

// Tokens mints Sandbox Tokens and caches them in memory, successes only,
// keyed by the Sandbox's UID, SPIFFE ID and claim UID, the audience and the
// lifetime: a re-created Sandbox (new UID) or a re-created claim (new claim
// UID) never meets its predecessor's token. An entry lapses at expire_time
// minus the request's margin (TokenCacheMargin for sandboxToken, a third of
// the lifetime for sandboxJwt). A refusal is never cached (D30: POD_NOT_RUNNING denies
// and the next request asks again); SANDBOX_UID_MISMATCH and
// SANDBOX_NOT_FOUND drop every entry of the Sandbox UID.
type Tokens struct {
	Minter TokenMinter
	// Timeout bounds one MintSandboxToken call (default
	// CredentialTimeout): inside the inner ext_proc's message timeout, so
	// the gateway, not Envoy, answers the Guest (D53).
	Timeout time.Duration
	// Max caps the cached entries (default 10000).
	Max int
	Now func() time.Time

	flights singleflight.Group
	mu      sync.Mutex
	entries map[TokenRequest]Token
}

func (t *Tokens) now() time.Time {
	if t.Now != nil {
		return t.Now()
	}
	return time.Now()
}

// Get returns a token for r, from the cache or minted, and whether it came
// from the cache. A refusal is a gRPC status (boxe-identity's, or
// errNoMinter), read with tokenFailure and tokenStatus.
func (t *Tokens) Get(ctx context.Context, r TokenRequest) (Token, bool, error) {
	if t == nil || t.Minter == nil {
		return Token{}, false, errNoMinter
	}
	if tok, ok := t.cached(r); ok {
		return tok, true, nil
	}
	key := fmt.Sprintf("%q", r)
	v, err, _ := t.flights.Do(key, func() (any, error) {
		if tok, ok := t.cached(r); ok {
			return tok, nil
		}
		// Detached from the first caller's context, so one Guest going
		// away does not fail the others waiting on the same mint.
		timeout := t.Timeout
		if timeout <= 0 {
			timeout = CredentialTimeout
		}
		mctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
		defer cancel()
		tok, err := t.mint(mctx, r)
		if err != nil {
			if f := tokenFailure(err); f == identityv1.FailureReason_SANDBOX_UID_MISMATCH.String() || f == identityv1.FailureReason_SANDBOX_NOT_FOUND.String() {
				t.evict(r.SandboxUID)
			}
			return Token{}, err
		}
		t.put(r, tok)
		return tok, nil
	})
	if err != nil {
		return Token{}, false, err
	}
	return v.(Token), false, nil
}

func (t *Tokens) mint(ctx context.Context, r TokenRequest) (Token, error) {
	resp, err := t.Minter.MintSandboxToken(ctx, &identityv1.MintSandboxTokenRequest{
		Namespace: r.Namespace, SandboxName: r.SandboxName, SandboxUid: r.SandboxUID,
		Audience: r.Audience, ExpirationSeconds: int64(r.lifetime() / time.Second),
	})
	if err != nil {
		return Token{}, err
	}
	// The contract: check what the token names before using it, and
	// discard it on any difference.
	id := resp.GetIdentity()
	if resp.GetToken() == "" || resp.GetExpireTime() == nil || id.GetSandboxUid() != r.SandboxUID || id.GetSpiffeId() != r.SPIFFEID ||
		id.GetNamespace() != r.Namespace || id.GetSandboxName() != r.SandboxName || id.GetClaimUid() != r.ClaimUID {
		return Token{}, errTokenIdentity
	}
	return Token{Value: resp.GetToken(), Expire: resp.GetExpireTime().AsTime()}, nil
}

// errTokenIdentity: boxe-identity answered with a token for another
// identity than asked (a stale view on one side): refused as unavailable.
var errTokenIdentity = status.Error(codes.Unavailable, "minted token names another identity")

func (t *Tokens) cached(r TokenRequest) (Token, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	tok, ok := t.entries[r]
	if !ok {
		return Token{}, false
	}
	if !t.now().Before(tok.Expire.Add(-r.margin())) {
		delete(t.entries, r)
		return Token{}, false
	}
	return tok, true
}

func (t *Tokens) put(r TokenRequest, tok Token) {
	now := t.now()
	if !now.Before(tok.Expire.Add(-r.margin())) {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.entries == nil {
		t.entries = map[TokenRequest]Token{}
	}
	max := t.Max
	if max <= 0 {
		max = defaultTokenCacheEntries
	}
	if len(t.entries) >= max {
		for k, e := range t.entries {
			if !now.Before(e.Expire.Add(-k.margin())) {
				delete(t.entries, k)
			}
		}
		if len(t.entries) >= max {
			return
		}
	}
	t.entries[r] = tok
}

func (t *Tokens) evict(sandboxUID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for k := range t.entries {
		if k.SandboxUID == sandboxUID {
			delete(t.entries, k)
		}
	}
}

// Len is the number of cached tokens, lapsed ones included until swept.
func (t *Tokens) Len() int {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.entries)
}

// tokenFailure names a mint error for the decision event and the metric:
// boxe-identity's FailureReason, or one of the gateway's own; never the
// error's message.
func tokenFailure(err error) string {
	switch {
	case errors.Is(err, errNoMinter):
		return failureProviderNotConfig
	case errors.Is(err, errTokenIdentity):
		return failureTokenIdentity
	}
	st, ok := status.FromError(err)
	if ok {
		for _, d := range st.Details() {
			if info, ok := d.(*errdetails.ErrorInfo); ok && info.GetDomain() == identityErrorDomain {
				if _, known := identityv1.FailureReason_value[info.GetReason()]; known {
					return info.GetReason()
				}
			}
		}
	}
	return failureMinterError
}

// tokenStatus is the status the Guest gets for a mint error
// (sandbox-token.md, Errors): 403 credential_refused when the Sandbox
// cannot have a token now (it is gone, re-created, not running, without an
// identity), 503 credential_unavailable for everything else, deployment
// faults (CALLER_NOT_TOKEN_MINTER) and transport failures included.
func tokenStatus(err error) (int, Reason) {
	switch status.Code(err) {
	case codes.NotFound, codes.Aborted, codes.FailedPrecondition, codes.InvalidArgument:
		if !errors.Is(err, errTokenIdentity) && !errors.Is(err, errNoMinter) {
			return 403, ReasonCredentialRefused
		}
	}
	return 503, ReasonCredentialUnavailable
}

// sandboxToken applies a sandboxToken credential to an allowed request to
// an ingress hostname (P4.6, docs/dev/contracts/ingress-gateway.md). In order,
// each step before the next: the hostname must be one of the ingress
// scheme (by syntax alone, never whether its Sandbox exists); the D67 limit
// on new hostnames; the token, from the cache or boxe-identity; the
// request's headers must stay within Envoy's limit. It returns the header
// to set, or a non-zero status and the reason to refuse with. The token is
// never logged, counted or put in the event.
func (s *Server) sandboxToken(ctx context.Context, c *policy.Credential, ev *Event, host, domain string, st headerStats) (*corev3.HeaderValueOption, int, Reason) {
	if _, err := ingress.ParseHost(host, domain); err != nil {
		return nil, 403, ReasonIngressHostInvalid
	}
	sbx := ev.Sandbox
	if sbx == nil || sbx.SandboxUID == "" || sbx.SandboxName == "" || sbx.Namespace == "" || sbx.SPIFFEID == "" {
		ev.Credential.Failure = failureSandboxIdentity
		s.CredentialMetrics.count(failureSandboxIdentity)
		return nil, 503, ReasonCredentialUnavailable
	}
	if !s.IngressLimiter.Allow(sbx.SandboxUID, host) {
		s.Log.Info("request refused: too many new ingress hostnames for this Sandbox", "spiffe_id", sbx.SPIFFEID,
			"sandbox_uid", sbx.SandboxUID, "host", ev.Destination.Host, "tunnel_id", ev.TunnelID, "request_id", ev.RequestID)
		return nil, 429, ReasonIngressRateLimited
	}
	start := time.Now()
	tok, cached, err := s.Tokens.Get(ctx, TokenRequest{
		Namespace: sbx.Namespace, SandboxName: sbx.SandboxName, SandboxUID: sbx.SandboxUID,
		SPIFFEID: sbx.SPIFFEID, ClaimUID: sbx.ClaimUID, Audience: c.Audience,
	})
	if !cached {
		outcome := "ok"
		if err != nil {
			code, _ := tokenStatus(err)
			outcome = strconv.Itoa(code)
		}
		s.CredentialMetrics.observe(outcome, time.Since(start))
	}
	if err != nil {
		failure := tokenFailure(err)
		ev.Credential.Failure = failure
		s.CredentialMetrics.count(failure)
		code, reason := tokenStatus(err)
		level := slog.LevelInfo
		if failure == identityv1.FailureReason_CALLER_NOT_TOKEN_MINTER.String() || failure == failureProviderNotConfig {
			level = slog.LevelError
		}
		s.Log.Log(ctx, level, "Sandbox Token not attached; request refused", "failure", failure, "grpc_code", grpcCode(err).String(),
			"audience", c.Audience, "spiffe_id", sbx.SPIFFEID, "status", code, "tunnel_id", ev.TunnelID, "request_id", ev.RequestID)
		return nil, code, reason
	}
	ev.Credential.Cached = cached
	if st.bytes-st.valueBytes[policy.SandboxTokenHeader]+len(policy.SandboxTokenHeader)+len(tok.Value) > MaxRequestHeaderBytes {
		ev.Credential.Failure = failureHeaderTooLarge
		s.CredentialMetrics.count(failureHeaderTooLarge)
		return nil, 403, ReasonCredentialRefused
	}
	s.CredentialMetrics.count("ok")
	ev.Credential.Injected = true
	return &corev3.HeaderValueOption{
		Header:       &corev3.HeaderValue{Key: policy.SandboxTokenHeader, RawValue: []byte(tok.Value)},
		AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
	}, 0, ""
}

// sandboxJWT is one sandboxJwt entry (D94): a Sandbox Token for the calling
// Sandbox, its rule's audience and lifetime, from the cache or
// boxe-identity, for any upstream that trusts the boxe issuer. No provider
// is involved. It returns the token (the header's value after the prefix),
// or a non-zero status and the reason to refuse with: 403
// credential_refused when the Sandbox cannot have a token now, 503
// credential_unavailable otherwise, as for sandboxToken.
func (s *Server) sandboxJWT(ctx context.Context, h policy.HeaderEffect, ev *Event, eh *EventHeader) ([]byte, int, Reason) {
	sbx := ev.Sandbox
	if sbx == nil || sbx.SandboxUID == "" || sbx.SandboxName == "" || sbx.Namespace == "" || sbx.SPIFFEID == "" {
		eh.Failure, ev.Credential.Failure = failureSandboxIdentity, failureSandboxIdentity
		s.CredentialMetrics.count(failureSandboxIdentity)
		return nil, 503, ReasonCredentialUnavailable
	}
	start := time.Now()
	tok, cached, err := s.Tokens.Get(ctx, JWTRequest(sbx, h))
	if !cached {
		outcome := "ok"
		if err != nil {
			code, _ := tokenStatus(err)
			outcome = strconv.Itoa(code)
		}
		s.CredentialMetrics.observe(outcome, time.Since(start))
	}
	if err != nil {
		failure := tokenFailure(err)
		eh.Failure, ev.Credential.Failure = failure, failure
		s.CredentialMetrics.count(failure)
		code, reason := tokenStatus(err)
		level := slog.LevelInfo
		if failure == identityv1.FailureReason_CALLER_NOT_TOKEN_MINTER.String() || failure == failureProviderNotConfig {
			level = slog.LevelError
		}
		s.Log.Log(ctx, level, "Sandbox Token not applied; request refused", "failure", failure, "grpc_code", grpcCode(err).String(),
			"header", h.Header, "audience", h.JWTAudience, "spiffe_id", sbx.SPIFFEID, "status", code, "tunnel_id", ev.TunnelID, "request_id", ev.RequestID)
		return nil, code, reason
	}
	eh.Cached = cached
	if cached {
		ev.Credential.Cached = true
	}
	s.CredentialMetrics.count("ok")
	return []byte(tok.Value), 0, ""
}
