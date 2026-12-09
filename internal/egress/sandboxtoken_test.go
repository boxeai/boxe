package egress

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	identityv1 "github.com/boxeai/boxe/api/proto/boxe/identity/v1"
	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/policy"
	"github.com/boxeai/boxe/internal/sigv4"
)

const (
	tokB     = "8080-b.research.sandboxes.internal"
	tokValue = "eyJ0eXAiOiJKV1QifQ.REAL-SANDBOX-TOKEN.sig"
	tokSPIFF = "spiffe://boxe.local/ns/research/sandbox/build-7"
)

// fakeMinter answers MintSandboxToken with a token naming the asked-for
// Sandbox, or err, and records the requests.
type fakeMinter struct {
	mu    sync.Mutex
	err   error
	calls []*identityv1.MintSandboxTokenRequest
	// identity, when set, replaces the identity the answer names.
	identity *identityv1.SandboxIdentity
	expire   time.Time
}

func (f *fakeMinter) MintSandboxToken(_ context.Context, in *identityv1.MintSandboxTokenRequest, _ ...grpc.CallOption) (*identityv1.MintSandboxTokenResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, in)
	if f.err != nil {
		return nil, f.err
	}
	id := f.identity
	if id == nil {
		id = &identityv1.SandboxIdentity{SpiffeId: tokSPIFF, Namespace: in.Namespace, SandboxName: in.SandboxName, SandboxUid: in.SandboxUid,
			ClaimName: "build-7", ClaimUid: "claim-uid"}
	}
	exp := f.expire
	if exp.IsZero() {
		exp = now.Add(time.Duration(in.ExpirationSeconds) * time.Second)
	}
	return &identityv1.MintSandboxTokenResponse{Token: tokValue, Identity: id, IssuedAt: timestamppb.New(now), ExpireTime: timestamppb.New(exp)}, nil
}

func (f *fakeMinter) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func identityError(code codes.Code, reason identityv1.FailureReason) error {
	st, _ := status.New(code, "refused").WithDetails(&errdetails.ErrorInfo{Domain: identityErrorDomain, Reason: reason.String(),
		Metadata: map[string]string{"namespace": "research", "sandbox_name": "build-7"}})
	return st.Err()
}

type tokHarness struct {
	*harness
	minter  *fakeMinter
	clock   *time.Time
	reg     *prometheus.Registry
	log     *bytes.Buffer
	limiter *IngressLimiter
}

// newTokHarness adds to the world's policy a sandboxToken rule for tokB and
// for every hostname of research (rule 3), and one for every hostname of
// namespace "other" with routes (rule 4).
func newTokHarness(t *testing.T) *tokHarness {
	t.Helper()
	h := newHarness(t, true)
	tok := &v1alpha1.Effects{SandboxToken: &v1alpha1.SandboxTokenEffect{Audience: policy.DefaultIngressAudience}}
	r3 := httpsRule(nil, tokB, "*.research.sandboxes.internal")
	r3.HTTPS.Effects = tok
	r4 := httpsRule(nil, "*.other.sandboxes.internal")
	r4.HTTPS.Effects = tok
	r4.HTTPS.Routes = []v1alpha1.Route{{Methods: []v1alpha1.Method{"GET"}, Paths: []string{"/ok", "/ok/**"}}}
	p := h.w.policies.policies[0]
	p.Spec.Rules = append(p.Spec.Rules, r3, r4)
	clock := now
	reg := prometheus.NewRegistry()
	th := &tokHarness{harness: h, minter: &fakeMinter{}, clock: &clock, reg: reg, log: &bytes.Buffer{}}
	nowFn := func() time.Time { return *th.clock }
	th.limiter = &IngressLimiter{Now: nowFn, Metrics: NewIngressLimitMetrics(reg)}
	h.srv.Tokens = &Tokens{Minter: th.minter, Now: nowFn}
	h.srv.IngressLimiter = th.limiter
	h.srv.CredentialMetrics = NewCredentialMetrics(reg)
	h.srv.Log = slog.New(slog.NewJSONHandler(th.log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	if rs := policy.Compile(h.w.policies.policies).Rejections(); len(rs) != 0 {
		t.Fatalf("test policy rejected: %+v", rs)
	}
	return th
}

func (h *tokHarness) get(host, path string, extra map[string]string) *extprocv3.ProcessingResponse {
	hd := hdrs("GET", host, path)
	for k, v := range extra {
		hd[k] = v
	}
	return h.srv.handle(context.Background(), requestAttrs(ChainMITM, host, "443"), hd)
}

// noTokenLeak fails if the token is anywhere but the header set on the
// upstream request: events, logs, metrics, a refusal.
func (h *tokHarness) noTokenLeak(t *testing.T, resp *extprocv3.ProcessingResponse, evs []map[string]any) {
	t.Helper()
	b, _ := json.Marshal(evs)
	if strings.Contains(string(b), "REAL-SANDBOX-TOKEN") || strings.Contains(h.log.String(), "REAL-SANDBOX-TOKEN") {
		t.Fatalf("the token leaked into an event or the log:\n%s\n%s", b, h.log.String())
	}
	if ir := resp.GetImmediateResponse(); ir != nil {
		if irb, _ := json.Marshal(ir); strings.Contains(string(irb), "REAL-SANDBOX-TOKEN") {
			t.Fatalf("the token is in a refusal: %s", irb)
		}
	}
	mfs, _ := h.reg.Gather()
	if mb, _ := json.Marshal(mfs); strings.Contains(string(mb), "REAL-SANDBOX-TOKEN") {
		t.Fatalf("the token is in a metric")
	}
}

func tokenSet(resp *extprocv3.ProcessingResponse) []*corev3.HeaderValueOption {
	var out []*corev3.HeaderValueOption
	for _, s := range setHeaders(resp) {
		if strings.EqualFold(s.GetHeader().GetKey(), policy.SandboxTokenHeader) {
			out = append(out, s)
		}
	}
	return out
}

func removed(resp *extprocv3.ProcessingResponse) []string {
	return resp.GetRequestHeaders().GetResponse().GetHeaderMutation().GetRemoveHeaders()
}

func metaField(resp *extprocv3.ProcessingResponse, key string) any {
	m := resp.GetDynamicMetadata().GetFields()[MetadataNamespace].GetStructValue().AsMap()
	return m[key]
}

// TestSandboxTokenAttached: on a request a sandboxToken rule allows, the
// Guest's own boxe-sandbox-token is removed and exactly one, the minted
// one, is set; the request is routed to the Ingress Gateway; the event
// names the credential and never the token.
func TestSandboxTokenAttached(t *testing.T) {
	h := newTokHarness(t)
	for _, host := range []string{tokB, "8080-c.research.sandboxes.internal"} {
		resp := h.get(host, "/x", map[string]string{policy.SandboxTokenHeader: "forged-by-the-guest"})
		if resp.GetImmediateResponse() != nil {
			t.Fatalf("%s refused: %v", host, resp)
		}
		set := tokenSet(resp)
		if len(set) != 1 || string(set[0].GetHeader().GetRawValue()) != tokValue || set[0].GetHeader().GetValue() != "" ||
			set[0].GetAppendAction() != corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD {
			t.Fatalf("%s: token headers %v", host, set)
		}
		if len(setHeaders(resp)) != 1 {
			t.Fatalf("%s: other headers set: %v", host, setHeaders(resp))
		}
		if !slices.Contains(removed(resp), policy.SandboxTokenHeader) || !slices.Contains(removed(resp), "x-request-id") {
			t.Fatalf("%s: removed %v", host, removed(resp))
		}
		if metaField(resp, "ingress") != true || metaField(resp, "host") != host {
			t.Fatalf("%s: metadata %v", host, resp.GetDynamicMetadata())
		}
		evs := h.events(t)
		if len(evs) != 1 || evField(evs[0], "decision") != "allow" || evField(evs[0], "credential.type") != "sandboxToken" ||
			evField(evs[0], "credential.injected") != true || evField(evs[0], "credential.audience") != "boxe-ingress" ||
			evField(evs[0], "credential.header") != policy.SandboxTokenHeader || evField(evs[0], "rule.index") != float64(3) {
			t.Fatalf("%s: events %v", host, evs)
		}
		h.noTokenLeak(t, resp, evs)
	}
	// One mint for both hostnames: the token names the Sandbox, not the
	// target.
	if h.minter.count() != 1 {
		t.Fatalf("mints %d, want 1", h.minter.count())
	}
	c := h.minter.calls[0]
	if c.Namespace != "research" || c.SandboxName != "build-7" || c.SandboxUid != "sbx-uid" || c.Audience != "boxe-ingress" || c.ExpirationSeconds != 900 {
		t.Fatalf("mint request %+v", c)
	}
}

// TestGuestTokenStrippedEverywhere: a Guest-sent boxe-sandbox-token is
// removed on every request the gateway forwards, to every destination and
// leg, Audit would-deny requests included; and it is never replaced there.
func TestGuestTokenStrippedEverywhere(t *testing.T) {
	h := newTokHarness(t)
	for _, tc := range []struct {
		name, chain, host, port string
	}{
		{"https", ChainMITM, "api.example.com", "443"},
		{"cleartext", ChainCleartext, "plain.example.com", "80"},
	} {
		hd := hdrs("GET", tc.host, "/x")
		hd[policy.SandboxTokenHeader] = "forged"
		resp := h.srv.handle(context.Background(), requestAttrs(tc.chain, tc.host, tc.port), hd)
		if resp.GetImmediateResponse() != nil {
			t.Fatalf("%s refused: %v", tc.name, resp)
		}
		if !slices.Contains(removed(resp), policy.SandboxTokenHeader) || len(tokenSet(resp)) != 0 || metaField(resp, "ingress") != nil {
			t.Fatalf("%s: removed %v, set %v, metadata %v", tc.name, removed(resp), setHeaders(resp), resp.GetDynamicMetadata())
		}
	}
	// A repeated header is removed whole: the list form, as Envoy sends it.
	resp, _ := h.srv.handleHeaders(context.Background(), requestAttrs(ChainMITM, "api.example.com", "443"),
		hdrs("GET", "api.example.com", "/"), headerStats{}, []sigv4.Header{{Name: policy.SandboxTokenHeader, Value: "a"}, {Name: policy.SandboxTokenHeader, Value: "b"}}, true)
	if !slices.Contains(removed(resp), policy.SandboxTokenHeader) {
		t.Fatalf("repeated: removed %v", removed(resp))
	}
	// Audit would-deny.
	h.w.policies.policies[0].Spec.EnforcementMode = v1alpha1.EnforcementModeAudit
	h.w.policies.policies[0].Spec.Rules[0].HTTPS.Routes = []v1alpha1.Route{}
	resp = h.get("api.example.com", "/x", map[string]string{policy.SandboxTokenHeader: "forged"})
	if !slices.Contains(removed(resp), policy.SandboxTokenHeader) || len(tokenSet(resp)) != 0 {
		t.Fatalf("audit: removed %v set %v", removed(resp), setHeaders(resp))
	}
	// Audit would-deny on an ingress hostname: forwarded to boxe-ingress
	// without any token, so it is refused there as unauthenticated.
	h.w.policies.policies[0].Spec.Rules[3].HTTPS.Routes = []v1alpha1.Route{}
	resp = h.get(tokB, "/x", map[string]string{policy.SandboxTokenHeader: "forged"})
	if resp.GetImmediateResponse() != nil || len(tokenSet(resp)) != 0 || !slices.Contains(removed(resp), policy.SandboxTokenHeader) || metaField(resp, "ingress") != true {
		t.Fatalf("audit ingress: %v", resp)
	}
	if h.minter.count() != 0 {
		t.Fatalf("minted %d times for requests that get no token", h.minter.count())
	}
	// The SigV4 signer never covers the header the gateway removes.
	r := sigv4Request(map[string]string{":method": "GET", ":authority": "a", ":path": "/"}, []sigv4.Header{{Name: "boxe-sandbox-token", Value: "x"}, {Name: "x-amz-date", Value: "d"}})
	if len(r.Headers) != 1 || r.Headers[0].Name != "x-amz-date" {
		t.Fatalf("sigv4 headers %v", r.Headers)
	}
}

// TestSandboxTokenOnlyOnMatchingRequests: no token, and no mint, for a
// request the rule does not allow (a route denial, TRACE and CONNECT
// included), for a hostname in the domain but outside its scheme, or for a
// destination outside the ingress domain.
func TestSandboxTokenOnlyOnMatchingRequests(t *testing.T) {
	h := newTokHarness(t)
	for _, tc := range []struct {
		name, method, host, path string
		status                   int
		reason                   Reason
	}{
		{"route not matched", "GET", "8080-x.other.sandboxes.internal", "/nope", 403, ReasonRouteNotMatched},
		{"route method", "POST", "8080-x.other.sandboxes.internal", "/ok", 403, ReasonRouteNotMatched},
		{"TRACE", "TRACE", tokB, "/", 403, ReasonRouteNotMatched},
		{"trace", "trace", tokB, "/", 403, ReasonRouteNotMatched},
		{"not a hostname of the scheme", "GET", "web.other.sandboxes.internal", "/ok", 403, ReasonIngressHostInvalid},
		{"port with a leading zero", "GET", "08080-x.other.sandboxes.internal", "/ok", 403, ReasonIngressHostInvalid},
		{"no rule", "GET", "9090-b.nobody.sandboxes.internal", "/", 403, ReasonNotCovered},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp := h.srv.handle(context.Background(), requestAttrs(ChainMITM, tc.host, "443"), hdrs(tc.method, tc.host, tc.path))
			ir := resp.GetImmediateResponse()
			if ir == nil || int(ir.GetStatus().GetCode()) != tc.status || reasonOf(ir) != string(tc.reason) {
				t.Fatalf("got %v, want %d %s", resp, tc.status, tc.reason)
			}
			evs := h.events(t)
			if len(evs) != 1 || evField(evs[0], "reason") != string(tc.reason) || evField(evs[0], "credential.injected") == true {
				t.Fatalf("events %v", evs)
			}
		})
	}
	// CONNECT never reaches the request decision (request_malformed).
	if ir := h.srv.handle(context.Background(), requestAttrs(ChainMITM, tokB, "443"), hdrs("CONNECT", tokB, "")).GetImmediateResponse(); ir == nil {
		t.Fatalf("CONNECT forwarded")
	}
	resp := h.get("api.example.com", "/", nil)
	if len(tokenSet(resp)) != 0 {
		t.Fatalf("a token on another destination: %v", setHeaders(resp))
	}
	if h.minter.count() != 0 {
		t.Fatalf("minted %d times", h.minter.count())
	}
	if n := testutil.ToFloat64(h.limiter.Metrics.Checks.WithLabelValues("new")); n != 0 {
		t.Fatalf("limiter consulted %v times for refused requests", n)
	}
}

func reasonOf(ir *extprocv3.ImmediateResponse) string {
	for _, s := range ir.GetHeaders().GetSetHeaders() {
		if s.GetHeader().GetKey() == DenyReasonHeader {
			return string(s.GetHeader().GetRawValue())
		}
	}
	return ""
}

// TestSandboxTokenCache: one mint per Sandbox and audience until shortly
// before the token expires; refusals are never cached; a refusal
// about the Sandbox drops its entries; a token naming another identity is
// discarded.
func TestSandboxTokenCache(t *testing.T) {
	h := newTokHarness(t)
	ok := func(what string) *extprocv3.ProcessingResponse {
		t.Helper()
		resp := h.get(tokB, "/", nil)
		if resp.GetImmediateResponse() != nil || len(tokenSet(resp)) != 1 {
			t.Fatalf("%s: %v", what, resp)
		}
		return resp
	}
	ok("first")
	ok("second")
	evs := h.events(t)
	if h.minter.count() != 1 || evField(evs[1], "credential.cached") != true || evField(evs[0], "credential.cached") != nil {
		t.Fatalf("mints %d, events %v", h.minter.count(), evs)
	}
	// Still cached just before the margin, minted again at it.
	*h.clock = now.Add(TokenLifetime - TokenCacheMargin - time.Second)
	ok("before the margin")
	if h.minter.count() != 1 {
		t.Fatalf("re-minted before the margin")
	}
	*h.clock = now.Add(TokenLifetime - TokenCacheMargin)
	h.minter.expire = h.clock.Add(TokenLifetime)
	ok("at the margin")
	if h.minter.count() != 2 {
		t.Fatalf("mints %d, want 2", h.minter.count())
	}
	if h.srv.Tokens.Len() != 1 {
		t.Fatalf("cache entries %d", h.srv.Tokens.Len())
	}
	h.events(t)

	// Refusals: status, failure, never cached.
	for _, tc := range []struct {
		name    string
		err     error
		status  int
		reason  Reason
		failure string
	}{
		{"pod not running", identityError(codes.FailedPrecondition, identityv1.FailureReason_POD_NOT_RUNNING), 403, ReasonCredentialRefused, "POD_NOT_RUNNING"},
		{"not claimed", identityError(codes.FailedPrecondition, identityv1.FailureReason_SANDBOX_NOT_CLAIMED), 403, ReasonCredentialRefused, "SANDBOX_NOT_CLAIMED"},
		{"sandbox gone", identityError(codes.NotFound, identityv1.FailureReason_SANDBOX_NOT_FOUND), 403, ReasonCredentialRefused, "SANDBOX_NOT_FOUND"},
		{"uid mismatch", identityError(codes.Aborted, identityv1.FailureReason_SANDBOX_UID_MISMATCH), 403, ReasonCredentialRefused, "SANDBOX_UID_MISMATCH"},
		{"not a minter", identityError(codes.PermissionDenied, identityv1.FailureReason_CALLER_NOT_TOKEN_MINTER), 503, ReasonCredentialUnavailable, "CALLER_NOT_TOKEN_MINTER"},
		{"unavailable", identityError(codes.Unavailable, identityv1.FailureReason_DEPENDENCY_UNAVAILABLE), 503, ReasonCredentialUnavailable, "DEPENDENCY_UNAVAILABLE"},
		{"transport", status.Error(codes.Unavailable, "connection refused"), 503, ReasonCredentialUnavailable, "MINTER_ERROR"},
		{"deadline", status.Error(codes.DeadlineExceeded, "slow"), 503, ReasonCredentialUnavailable, "MINTER_ERROR"},
		{"unknown reason", identityError(codes.NotFound, identityv1.FailureReason(999)), 403, ReasonCredentialRefused, "MINTER_ERROR"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newTokHarness(t)
			h.minter.err = tc.err
			for range 2 {
				resp := h.get(tokB, "/", nil)
				ir := resp.GetImmediateResponse()
				if ir == nil || int(ir.GetStatus().GetCode()) != tc.status || reasonOf(ir) != string(tc.reason) {
					t.Fatalf("got %v", resp)
				}
				evs := h.events(t)
				if len(evs) != 1 || evField(evs[0], "credential.failure") != tc.failure || evField(evs[0], "credential.injected") != false {
					t.Fatalf("events %v", evs)
				}
				h.noTokenLeak(t, resp, evs)
			}
			if h.minter.count() != 2 {
				t.Fatalf("mints %d: a refusal was cached", h.minter.count())
			}
			// It succeeds on the next request once boxe-identity does.
			h.minter.err = nil
			if resp := h.get(tokB, "/", nil); len(tokenSet(resp)) != 1 {
				t.Fatalf("after recovery: %v", resp)
			}
		})
	}

	// A refusal about the Sandbox drops its cached tokens.
	toks := &Tokens{Minter: &fakeMinter{}, Now: func() time.Time { return now }}
	r := TokenRequest{Namespace: "research", SandboxName: "build-7", SandboxUID: "sbx-uid", ClaimUID: "claim-uid", SPIFFEID: tokSPIFF, Audience: "boxe-ingress"}
	if _, _, err := toks.Get(context.Background(), r); err != nil || toks.Len() != 1 {
		t.Fatalf("get: %v, %d entries", err, toks.Len())
	}
	other := r
	other.Audience = "x"
	toks.Minter.(*fakeMinter).err = identityError(codes.Aborted, identityv1.FailureReason_SANDBOX_UID_MISMATCH)
	if _, _, err := toks.Get(context.Background(), other); err == nil || toks.Len() != 0 {
		t.Fatalf("after SANDBOX_UID_MISMATCH: %v, %d entries", err, toks.Len())
	}
	// Keys: another UID, SPIFFE ID or claim UID never meets the entry.
	toks = &Tokens{Minter: &fakeMinter{}, Now: func() time.Time { return now }}
	_, _, _ = toks.Get(context.Background(), r)
	for _, mut := range []func(*TokenRequest){
		func(r *TokenRequest) { r.SandboxUID = "sbx-uid-2" },
		func(r *TokenRequest) { r.ClaimUID = "claim-2" },
	} {
		k := r
		mut(&k)
		if _, cached, _ := toks.Get(context.Background(), k); cached {
			t.Fatalf("%+v met the entry of %+v", k, r)
		}
	}
}

// TestSandboxTokenIdentityChecked: a token that names another Sandbox than
// asked is discarded and the request refused; so is a request whose tunnel
// carries no Sandbox identity; and a gateway without a minter refuses.
func TestSandboxTokenIdentityChecked(t *testing.T) {
	for _, tc := range []struct {
		name string
		id   *identityv1.SandboxIdentity
	}{
		{"another UID", &identityv1.SandboxIdentity{SpiffeId: tokSPIFF, Namespace: "research", SandboxName: "build-7", SandboxUid: "other", ClaimName: "build-7", ClaimUid: "claim-uid"}},
		{"another SPIFFE ID", &identityv1.SandboxIdentity{SpiffeId: "spiffe://boxe.local/ns/research/sandbox/other", Namespace: "research", SandboxName: "build-7", SandboxUid: "sbx-uid", ClaimName: "build-7", ClaimUid: "claim-uid"}},
		{"another claim", &identityv1.SandboxIdentity{SpiffeId: tokSPIFF, Namespace: "research", SandboxName: "build-7", SandboxUid: "sbx-uid", ClaimName: "build-7", ClaimUid: "c"}},
		{"no claim", &identityv1.SandboxIdentity{SpiffeId: tokSPIFF, Namespace: "research", SandboxName: "build-7", SandboxUid: "sbx-uid"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newTokHarness(t)
			h.minter.identity = tc.id
			resp := h.get(tokB, "/", nil)
			ir := resp.GetImmediateResponse()
			if ir == nil || ir.GetStatus().GetCode() != 503 || len(tokenSet(resp)) != 0 {
				t.Fatalf("got %v", resp)
			}
			if evs := h.events(t); evField(evs[0], "credential.failure") != failureTokenIdentity {
				t.Fatalf("events %v", evs)
			}
			if h.srv.Tokens.Len() != 0 {
				t.Fatalf("a mismatched token was cached")
			}
		})
	}
	h := newTokHarness(t)
	h.srv.Tokens = nil
	if ir := h.get(tokB, "/", nil).GetImmediateResponse(); ir == nil || ir.GetStatus().GetCode() != 503 {
		t.Fatalf("no minter: %v", ir)
	}
	if evs := h.events(t); evField(evs[0], "credential.failure") != failureProviderNotConfig {
		t.Fatalf("events %v", evs)
	}
	h = newTokHarness(t)
	attrs := requestAttrs(ChainMITM, tokB, "443")
	attrs["filter_state['dev.boxe.sandbox']"] = `{"spiffe_id":"` + tokSPIFF + `","namespace":"research","name":"build-7"}`
	if ir := h.srv.handle(context.Background(), attrs, hdrs("GET", tokB, "/")).GetImmediateResponse(); ir == nil || ir.GetStatus().GetCode() != 503 {
		t.Fatalf("no Sandbox UID: %v", ir)
	}
	if h.minter.count() != 0 {
		t.Fatalf("minted without the Sandbox's identity")
	}
}

// TestSandboxTokenHeaderTooLarge: the request is refused rather than sent
// past Envoy's header limit with the token.
func TestSandboxTokenHeaderTooLarge(t *testing.T) {
	h := newTokHarness(t)
	big := strings.Repeat("a", MaxRequestHeaderBytes-len(tokValue))
	resp := h.get(tokB, "/", map[string]string{"x-big": big})
	if ir := resp.GetImmediateResponse(); ir == nil || ir.GetStatus().GetCode() != 403 || reasonOf(ir) != string(ReasonCredentialRefused) {
		t.Fatalf("got %v", resp)
	}
	if evs := h.events(t); evField(evs[0], "credential.failure") != failureHeaderTooLarge {
		t.Fatalf("events %v", evs)
	}
}

// TestIngressLimiter: the ingress hostname bucket, per Sandbox: Burst new hostnames at
// once, then one per 1/Rate; a hostname opened within the window is never
// limited and spends nothing; past the window it is new again; Sandboxes
// do not share a bucket; past MaxSandboxes a new one is refused.
func TestIngressLimiter(t *testing.T) {
	clock := now
	reg := prometheus.NewRegistry()
	l := &IngressLimiter{Now: func() time.Time { return clock }, Metrics: NewIngressLimitMetrics(reg)}
	host := func(i int) string { return fmt.Sprintf("%d-x.ns.sandboxes.internal", 8000+i) }
	for i := range DefaultIngressNewHostBurst {
		if !l.Allow("a", host(i)) {
			t.Fatalf("new hostname %d refused within the burst", i)
		}
	}
	if l.Allow("a", host(100)) {
		t.Fatalf("hostname past the burst admitted")
	}
	for i := range DefaultIngressNewHostBurst {
		if !l.Allow("a", host(i)) {
			t.Fatalf("repeat hostname %d refused", i)
		}
	}
	if !l.Allow("b", host(100)) {
		t.Fatalf("another Sandbox shares the bucket")
	}
	clock = clock.Add(9 * time.Second)
	if l.Allow("a", host(100)) {
		t.Fatalf("admitted before the refill")
	}
	clock = clock.Add(time.Second)
	if !l.Allow("a", host(100)) || l.Allow("a", host(101)) {
		t.Fatalf("refill: one new hostname per 10 s")
	}
	// Kept alive by use: host(0) used every 10 minutes is never new.
	for range 3 {
		clock = clock.Add(10 * time.Minute)
		if !l.Allow("a", host(0)) {
			t.Fatalf("a hostname in use became new")
		}
	}
	// host(1) was last used more than 15 minutes ago: new again, and the
	// bucket has refilled meanwhile.
	if !l.Allow("a", host(1)) {
		t.Fatalf("an expired hostname was refused with a full bucket")
	}
	if got := testutil.ToFloat64(l.Metrics.Checks.WithLabelValues("rate_limited")); got != 3 {
		t.Fatalf("rate_limited %v", got)
	}
	if got := testutil.ToFloat64(l.Metrics.Checks.WithLabelValues("new")); got != float64(DefaultIngressNewHostBurst)+3 {
		t.Fatalf("new %v", got)
	}
	if l.Allow("", host(1)) {
		t.Fatalf("no Sandbox key admitted")
	}
	var nilLimiter *IngressLimiter
	if !nilLimiter.Allow("a", host(1)) {
		t.Fatalf("nil limiter refuses")
	}
	// The Sandbox cap, and the sweep that makes room.
	small := &IngressLimiter{MaxSandboxes: 2, Now: func() time.Time { return clock }}
	if !small.Allow("s1", host(0)) || !small.Allow("s2", host(0)) || small.Allow("s3", host(0)) {
		t.Fatalf("cap of 2 not enforced")
	}
	clock = clock.Add(DefaultIngressNewHostWindow + time.Minute)
	if !small.Allow("s3", host(0)) {
		t.Fatalf("idle Sandboxes not swept")
	}
}

// TestIngressRateLimited: past the limit the request is refused 429 at the
// Egress Gateway, before any mint and so before any connection to
// boxe-ingress, with an event naming the Sandbox and Retry-After; whether
// the target exists is never asked.
func TestIngressRateLimited(t *testing.T) {
	h := newTokHarness(t)
	for i := range DefaultIngressNewHostBurst {
		host := fmt.Sprintf("8080-peer%d.research.sandboxes.internal", i)
		if resp := h.get(host, "/", nil); resp.GetImmediateResponse() != nil {
			t.Fatalf("%s refused: %v", host, resp)
		}
	}
	h.events(t)
	mints := h.minter.count()
	resp := h.get("8080-one-more.research.sandboxes.internal", "/", nil)
	ir := resp.GetImmediateResponse()
	if ir == nil || ir.GetStatus().GetCode() != 429 || reasonOf(ir) != string(ReasonIngressRateLimited) {
		t.Fatalf("got %v", resp)
	}
	retry := false
	for _, s := range ir.GetHeaders().GetSetHeaders() {
		retry = retry || (s.GetHeader().GetKey() == "retry-after" && string(s.GetHeader().GetRawValue()) == "10")
	}
	if !retry {
		t.Fatalf("no retry-after: %v", ir.GetHeaders())
	}
	evs := h.events(t)
	if len(evs) != 1 || evField(evs[0], "reason") != string(ReasonIngressRateLimited) || evField(evs[0], "sandbox.spiffe_id") != tokSPIFF ||
		evField(evs[0], "sandbox.sandbox_uid") != "sbx-uid" || evField(evs[0], "decision") != "deny" {
		t.Fatalf("events %v", evs)
	}
	if h.minter.count() != mints {
		t.Fatalf("minted for a refused request")
	}
	// A hostname already open is still served.
	if resp := h.get("8080-peer0.research.sandboxes.internal", "/", nil); resp.GetImmediateResponse() != nil {
		t.Fatalf("repeat refused: %v", resp)
	}
}

// TestSandboxJWT: a replaceHeaders entry with sandboxJwt puts a
// Sandbox Token for the calling Sandbox, minted with the rule's audience
// and lifetime, into the header after the prefix, for an ordinary upstream
// (not the Ingress Gateway, no ingress limit); only when the request
// carries the header. The token is reused until a third of its lifetime is
// left, refusals are never cached, and it is never logged.
func TestSandboxJWT(t *testing.T) {
	h := newTokHarness(t)
	rules := h.w.policies.policies[0].Spec.Rules
	rules[0].HTTPS.Effects = &v1alpha1.Effects{ReplaceHeaders: []v1alpha1.ReplaceHeader{
		{Header: "Authorization", Prefix: "Bearer ", SandboxJWT: &v1alpha1.SandboxJWT{Audiences: []string{"https://api.example.com"}, ExpirationSeconds: 900}},
	}}
	call := func(withHeader bool) *extprocv3.ProcessingResponse {
		hd := hdrs("GET", "api.example.com", "/")
		if !withHeader {
			delete(hd, "authorization")
		}
		return h.srv.handle(context.Background(), requestAttrs(ChainMITM, "api.example.com", "443"), hd)
	}
	resp := call(true)
	sets := setHeaders(resp)
	if len(sets) != 1 || sets[0].GetHeader().GetKey() != "authorization" || string(sets[0].GetHeader().GetRawValue()) != "Bearer "+tokValue {
		t.Fatalf("set headers %v (%v)", sets, resp)
	}
	if md := resp.GetDynamicMetadata().GetFields()[MetadataNamespace].GetStructValue().GetFields(); md["ingress"] != nil {
		t.Fatalf("a sandboxJwt request is routed to the Ingress Gateway: %v", md)
	}
	if h.minter.count() != 1 {
		t.Fatalf("mints %d", h.minter.count())
	}
	m := h.minter.calls[0]
	if m.Audience != "https://api.example.com" || m.ExpirationSeconds != 900 || m.Namespace != "research" || m.SandboxName != "build-7" || m.SandboxUid != "sbx-uid" {
		t.Fatalf("mint request %v", m)
	}
	evs := h.events(t)
	expectFields(t, evs[0], map[string]any{"decision": "allow", "credential.type": "replaceHeaders", "credential.injected": true,
		"credential.headers.authorization.audience": "https://api.example.com", "credential.headers.authorization.expiration_seconds": 900.0,
		"credential.headers.authorization.injected": true, "credential.headers.authorization.cached": nil})
	h.noTokenLeak(t, resp, evs)

	// No header: nothing minted, nothing set.
	if resp := call(false); len(setHeaders(resp)) != 0 || h.minter.count() != 1 {
		t.Fatalf("without the header: %v, mints %d", setHeaders(resp), h.minter.count())
	}
	h.events(t)

	// Reused until a third of the lifetime (300 s of 900) is left.
	*h.clock = now.Add(600*time.Second - time.Second)
	call(true)
	if h.minter.count() != 1 {
		t.Fatalf("re-minted with more than a third left")
	}
	expectFields(t, h.events(t)[0], map[string]any{"credential.headers.authorization.cached": true, "credential.cached": true})
	*h.clock = now.Add(600 * time.Second)
	h.minter.expire = h.clock.Add(900 * time.Second)
	call(true)
	if h.minter.count() != 2 {
		t.Fatalf("mints %d at a third left, want 2", h.minter.count())
	}
	h.events(t)

	// Another lifetime or audience is another cache entry.
	rules[0].HTTPS.Effects.ReplaceHeaders[0].SandboxJWT.ExpirationSeconds = 600
	call(true)
	if h.minter.count() != 3 || h.minter.calls[2].ExpirationSeconds != 600 {
		t.Fatalf("mints %d", h.minter.count())
	}
	h.events(t)

	// Refusals: 403 when the Sandbox cannot have a token, 503 otherwise;
	// never cached.
	for _, c := range []struct {
		err     error
		status  int
		reason  Reason
		failure string
	}{
		{identityError(codes.FailedPrecondition, identityv1.FailureReason_POD_NOT_RUNNING), 403, ReasonCredentialRefused, "POD_NOT_RUNNING"},
		{identityError(codes.Unavailable, identityv1.FailureReason_DEPENDENCY_UNAVAILABLE), 503, ReasonCredentialUnavailable, "DEPENDENCY_UNAVAILABLE"},
		{identityError(codes.PermissionDenied, identityv1.FailureReason_CALLER_NOT_TOKEN_MINTER), 503, ReasonCredentialUnavailable, "CALLER_NOT_TOKEN_MINTER"},
	} {
		rules[0].HTTPS.Effects.ReplaceHeaders[0].SandboxJWT.ExpirationSeconds = 301 // a fresh cache key
		h.minter.err = c.err
		resp := call(true)
		ir := resp.GetImmediateResponse()
		if ir == nil || int(ir.GetStatus().GetCode()) != c.status || string(ir.GetHeaders().GetSetHeaders()[0].GetHeader().GetRawValue()) != string(c.reason) {
			t.Fatalf("%s: %v", c.failure, resp)
		}
		evs := h.events(t)
		expectFields(t, evs[0], map[string]any{"reason": string(c.reason), "credential.failure": nil,
			"credential.headers.authorization.failure": nil})
		h.noTokenLeak(t, resp, evs)
	}
	h.minter.err = nil
	if resp := call(true); len(setHeaders(resp)) != 1 {
		t.Fatalf("not asked again after a refusal: %v", resp)
	}
	h.events(t)
	// No minter at all: 503.
	h.srv.Tokens = nil
	if ir := call(true).GetImmediateResponse(); ir == nil || ir.GetStatus().GetCode() != 503 {
		t.Fatalf("no minter: %v", ir)
	}
}

// TestSandboxJWTWithSecret: a sandboxJwt entry and a credentialUri entry on
// one rule each replace their header in one request.
func TestSandboxJWTWithSecret(t *testing.T) {
	h := newTokHarness(t)
	creds := &fakeCredentials{value: []byte(testSecret)}
	h.srv.Credentials = creds
	h.w.policies.policies[0].Spec.Rules[0].HTTPS.Effects = &v1alpha1.Effects{ReplaceHeaders: []v1alpha1.ReplaceHeader{
		{Header: "x-caller", SandboxJWT: &v1alpha1.SandboxJWT{Audiences: []string{"https://api.example.com"}, ExpirationSeconds: 300}},
		{Header: "authorization", Prefix: "Bearer ", CredentialURI: apiURI},
	}}
	hd := hdrs("GET", "api.example.com", "/")
	hd["x-caller"] = "placeholder"
	resp := h.srv.handle(context.Background(), requestAttrs(ChainMITM, "api.example.com", "443"), hd)
	got := map[string]string{}
	for _, s := range setHeaders(resp) {
		got[s.GetHeader().GetKey()] = string(s.GetHeader().GetRawValue())
	}
	if len(got) != 2 || got["x-caller"] != tokValue || got["authorization"] != "Bearer "+testSecret || len(creds.calls) != 1 || h.minter.count() != 1 {
		t.Fatalf("set %v, calls %d, mints %d", got, len(creds.calls), h.minter.count())
	}
	h.events(t)
}

// TestTokenRequestMargins: the sandboxToken effect keeps the 15-minute
// token and 2-minute margin; a sandboxJwt reuses until a third is left.
func TestTokenRequestMargins(t *testing.T) {
	if r := (TokenRequest{}); r.lifetime() != TokenLifetime || r.margin() != TokenCacheMargin {
		t.Errorf("sandboxToken: %v %v", r.lifetime(), r.margin())
	}
	r := JWTRequest(&EventSandbox{}, policy.HeaderEffect{JWTAudience: "a", JWTExpirationSeconds: 3600})
	if r.lifetime() != time.Hour || r.margin() != 20*time.Minute || r.Audience != "a" {
		t.Errorf("sandboxJwt: %+v", r)
	}
}
