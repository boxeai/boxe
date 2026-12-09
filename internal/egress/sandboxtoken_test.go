package egress

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	identityv1 "github.com/boxeai/boxe/api/proto/boxe/identity/v1"
	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/policy"
)

const (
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
	minter *fakeMinter
	clock  *time.Time
	reg    *prometheus.Registry
	log    *bytes.Buffer
}

func newTokHarness(t *testing.T) *tokHarness {
	t.Helper()
	h := newHarness(t, true)
	clock := now
	reg := prometheus.NewRegistry()
	th := &tokHarness{harness: h, minter: &fakeMinter{}, clock: &clock, reg: reg, log: &bytes.Buffer{}}
	nowFn := func() time.Time { return *th.clock }
	h.srv.Tokens = &Tokens{Minter: th.minter, Now: nowFn}
	h.srv.CredentialMetrics = NewCredentialMetrics(reg)
	h.srv.Log = slog.New(slog.NewJSONHandler(th.log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	return th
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

// TestSandboxTokenCache: one mint per Sandbox and audience until shortly
// before the token expires; refusals are never cached; a refusal
// about the Sandbox drops its entries; a token naming another identity is
// discarded.
func TestSandboxTokenCache(t *testing.T) {
	// A refusal about the Sandbox drops its cached tokens.
	toks := &Tokens{Minter: &fakeMinter{}, Now: func() time.Time { return now }}
	r := TokenRequest{Namespace: "research", SandboxName: "build-7", SandboxUID: "sbx-uid", ClaimUID: "claim-uid", SPIFFEID: tokSPIFF, Audience: "https://api.example.com", Lifetime: 900 * time.Second, Margin: 300 * time.Second}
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
	// A token naming another identity is discarded and never cached.
	for _, id := range []*identityv1.SandboxIdentity{
		{SpiffeId: tokSPIFF, Namespace: "research", SandboxName: "build-7", SandboxUid: "other", ClaimName: "build-7", ClaimUid: "claim-uid"},
		{SpiffeId: "spiffe://boxe.local/ns/research/sandbox/other", Namespace: "research", SandboxName: "build-7", SandboxUid: "sbx-uid", ClaimName: "build-7", ClaimUid: "claim-uid"},
		{SpiffeId: tokSPIFF, Namespace: "research", SandboxName: "build-7", SandboxUid: "sbx-uid", ClaimName: "build-7", ClaimUid: "c"},
		{SpiffeId: tokSPIFF, Namespace: "research", SandboxName: "build-7", SandboxUid: "sbx-uid"},
	} {
		toks = &Tokens{Minter: &fakeMinter{identity: id}, Now: func() time.Time { return now }}
		if _, _, err := toks.Get(context.Background(), r); err == nil || toks.Len() != 0 {
			t.Fatalf("identity mismatch %+v: err=%v len=%d", id, err, toks.Len())
		}
	}
}

// TestSandboxJWT: a replaceHeaders entry with sandboxJwt puts a
// Sandbox Token for the calling Sandbox, minted with the rule's audience
// and lifetime, into the header after the prefix, for an ordinary upstream;
// only when the request carries the header. The token is reused until a
// third of its lifetime is left, refusals are never cached, and it is never
// logged.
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

// TestTokenRequestMargins: a sandboxJwt reuses until a third is left.
func TestTokenRequestMargins(t *testing.T) {
	r := JWTRequest(&EventSandbox{}, policy.HeaderEffect{JWTAudience: "a", JWTExpirationSeconds: 3600})
	if r.lifetime() != time.Hour || r.margin() != 20*time.Minute || r.Audience != "a" {
		t.Errorf("sandboxJwt: %+v", r)
	}
}
