package egress

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strconv"
	"strings"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/structpb"

	credproviderv1 "github.com/samueltorres/boxe/api/proto/boxe/credprovider/v1"
	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/credprovider"
	"github.com/samueltorres/boxe/internal/policy"
)

const testSecret = "sk-REAL-9f2c1e7d"

type fetchCall struct {
	uri string
	id  string
}

// The URIs of the credential harness's rules.
const (
	apiURI   = "boxe-secret://k8s.boxe.dev/research/anthropic/api-key"
	clearURI = "boxe-secret://k8s.boxe.dev/research/clear/k"
)

// fakeCredentials answers every Fetch with values[uri], or else value, or
// err; every FetchAWS with aws or awsErr; and records calls.
type fakeCredentials struct {
	value  []byte
	values map[string][]byte
	err    error
	calls  []fetchCall

	aws      AWSCredentials
	awsErr   error
	awsCalls []AWSRequest
}

func (f *fakeCredentials) FetchAWS(_ context.Context, r AWSRequest) (AWSCredentials, error) {
	f.awsCalls = append(f.awsCalls, r)
	if f.awsErr != nil {
		return AWSCredentials{}, f.awsErr
	}
	return f.aws, nil
}

func (f *fakeCredentials) Fetch(_ context.Context, uri, id string) ([]byte, error) {
	f.calls = append(f.calls, fetchCall{uri, id})
	if f.err != nil {
		return nil, f.err
	}
	if v, ok := f.values[uri]; ok {
		return v, nil
	}
	return f.value, nil
}

type credHarness struct {
	*harness
	creds   *fakeCredentials
	metrics *CredentialMetrics
	reg     *prometheus.Registry
	log     *bytes.Buffer
}

// replace is a replaceHeaders effect.
func replace(hs ...v1alpha1.ReplaceHeader) *v1alpha1.Effects {
	return &v1alpha1.Effects{ReplaceHeaders: hs}
}

// newCredHarness gives the world's api.example.com rule (index 0) the
// effect Authorization: "Bearer " + apiURI, and its plain.example.com rule
// (index 2) x-api-key from clearURI.
func newCredHarness(t *testing.T) *credHarness {
	t.Helper()
	h := newHarness(t, true)
	rules := h.w.policies.policies[0].Spec.Rules
	rules[0].HTTPS.Effects = replace(v1alpha1.ReplaceHeader{Header: "Authorization", Prefix: "Bearer ", CredentialURI: apiURI})
	rules[2].HTTP.Effects = replace(v1alpha1.ReplaceHeader{Header: "x-api-key", CredentialURI: clearURI})
	rules[2].HTTP.AllowCleartextCredential = true
	reg := prometheus.NewRegistry()
	ch := &credHarness{harness: h, creds: &fakeCredentials{value: []byte(testSecret)}, log: &bytes.Buffer{},
		reg: reg, metrics: NewCredentialMetrics(reg)}
	h.srv.Credentials, h.srv.CredentialMetrics = ch.creds, ch.metrics
	h.srv.Log = slog.New(slog.NewJSONHandler(ch.log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	return ch
}

func setHeaders(resp *extprocv3.ProcessingResponse) []*corev3.HeaderValueOption {
	return resp.GetRequestHeaders().GetResponse().GetHeaderMutation().GetSetHeaders()
}

// noLeak fails if the secret appears in any event, log line or response
// to the Guest (a refusal's headers and body).
func (h *credHarness) noLeak(t *testing.T, resp *extprocv3.ProcessingResponse, evs []map[string]any) {
	t.Helper()
	b, _ := json.Marshal(evs)
	if strings.Contains(string(b), testSecret) || strings.Contains(h.log.String(), testSecret) {
		t.Fatalf("the secret leaked into an event or the log:\n%s\n%s", b, h.log.String())
	}
	if ir := resp.GetImmediateResponse(); ir != nil {
		irb, _ := json.Marshal(ir)
		if strings.Contains(string(irb), testSecret) {
			t.Fatalf("the secret is in a refusal: %s", irb)
		}
	}
	mfs, err := h.reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(mfs); strings.Contains(string(b), testSecret) {
		t.Fatalf("the secret is in a metric: %s", b)
	}
}

func TestCredentialInjected(t *testing.T) {
	h := newCredHarness(t)
	resp := h.srv.handle(context.Background(), requestAttrs(ChainMITM, "api.example.com", "443"), hdrs("GET", "api.example.com", "/v1/x"))
	if resp.GetImmediateResponse() != nil {
		t.Fatalf("refused: %v", resp)
	}
	sets := setHeaders(resp)
	if len(sets) != 1 || sets[0].GetHeader().GetKey() != "authorization" || string(sets[0].GetHeader().GetRawValue()) != "Bearer "+testSecret ||
		sets[0].GetAppendAction() != corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD || sets[0].GetHeader().GetValue() != "" {
		t.Fatalf("set headers %v", sets)
	}
	if rm := resp.GetRequestHeaders().GetResponse().GetHeaderMutation().GetRemoveHeaders(); len(rm) != 2 || rm[0] != "x-request-id" || rm[1] != "boxe-sandbox-token" {
		t.Fatalf("remove headers %v", rm)
	}
	want := fetchCall{apiURI, "spiffe://boxe.local/ns/research/direct/build-7"}
	if len(h.creds.calls) != 1 || h.creds.calls[0] != want {
		t.Fatalf("fetch calls %+v, want %+v", h.creds.calls, want)
	}
	evs := h.events(t)
	expectFields(t, evs[0], map[string]any{"decision": "allow", "reason": "rule_matched", "credential.type": "replaceHeaders",
		"credential.injected": true, "credential.failure": nil,
		"credential.headers.authorization.credential_uri": apiURI, "credential.headers.authorization.provider": "k8s.boxe.dev",
		"credential.headers.authorization.injected": true})
	h.noLeak(t, resp, evs)
	if n := testutil.CollectAndCount(h.metrics.Latency, "boxe_credential_fetch_duration_seconds"); n != 1 {
		t.Fatalf("latency series %d, want 1", n)
	}
	if got := testutil.ToFloat64(h.metrics.Fetches.WithLabelValues("ok")); got != 1 {
		t.Fatalf("ok fetches %v", got)
	}
}

func TestCredentialCleartext(t *testing.T) {
	h := newCredHarness(t)
	hd := hdrs("POST", "plain.example.com", "/p")
	hd["x-api-key"] = "placeholder"
	resp := h.srv.handle(context.Background(), requestAttrs(ChainCleartext, "", "80"), hd)
	if sets := setHeaders(resp); len(sets) != 1 || sets[0].GetHeader().GetKey() != "x-api-key" || string(sets[0].GetHeader().GetRawValue()) != testSecret {
		t.Fatalf("set headers %v (%v)", sets, resp)
	}
	if h.creds.calls[0].uri != clearURI {
		t.Fatalf("calls %+v", h.creds.calls)
	}
}

// Without the header nothing is injected and the provider is not called;
// the request is still allowed. So are requests to hosts whose rule has no
// credential, and requests the policy denies.
func TestCredentialNotApplied(t *testing.T) {
	for _, tc := range []struct {
		name    string
		attrs   map[string]string
		hdrs    map[string]string
		setup   func(*world)
		reason  string
		credEv  bool
		allowed bool
	}{
		{name: "header absent", attrs: requestAttrs(ChainMITM, "api.example.com", "443"),
			hdrs: func() map[string]string {
				m := hdrs("GET", "api.example.com", "/")
				delete(m, "authorization")
				return m
			}(),
			reason: "rule_matched", credEv: true, allowed: true},
		{name: "other header only", attrs: requestAttrs(ChainCleartext, "", "80"), hdrs: hdrs("GET", "plain.example.com", "/"),
			reason: "rule_matched", credEv: true, allowed: true},
		{name: "host without credential", attrs: requestAttrs(ChainMITM, "other.example.com", "443"), hdrs: hdrs("GET", "other.example.com", "/"),
			setup: func(w *world) {
				w.policies.policies[0].Spec.Rules = append(w.policies.policies[0].Spec.Rules, httpsRule(nil, "other.example.com"))
			}, reason: "rule_matched", allowed: true},
		{name: "host covered nowhere", attrs: requestAttrs(ChainMITM, "evil.example.com", "443"), hdrs: hdrs("GET", "evil.example.com", "/"), reason: "not_covered"},
		{name: "authority differs from the server name", attrs: requestAttrs(ChainMITM, "api.example.com", "443"), hdrs: hdrs("GET", "evil.example.com", "/"), reason: "host_sni_mismatch"},
		{name: "passthrough host", attrs: requestAttrs(ChainMITM, "pinned.example.com", "443"), hdrs: hdrs("GET", "pinned.example.com", "/"), reason: "not_covered"},
		{name: "route denied", attrs: requestAttrs(ChainMITM, "api.example.com", "443"), hdrs: hdrs("GET", "api.example.com", "/v1/admin"),
			setup: withAPIRoutes(messagesRoute), reason: "route_not_matched"},
		// D59: a credential rule without routes allows any method but
		// TRACE (and CONNECT, refused earlier as request_malformed).
		{name: "TRACE on a credential rule without routes", attrs: requestAttrs(ChainMITM, "api.example.com", "443"), hdrs: hdrs("TRACE", "api.example.com", "/"),
			reason: "route_not_matched"},
		{name: "trace, lower case", attrs: requestAttrs(ChainMITM, "api.example.com", "443"), hdrs: hdrs("trace", "api.example.com", "/"),
			reason: "route_not_matched"},
		{name: "cleartext TRACE on a credential rule", attrs: requestAttrs(ChainCleartext, "", "80"), hdrs: hdrs("TRACE", "plain.example.com", "/"),
			reason: "route_not_matched"},
		{name: "CONNECT", attrs: requestAttrs(ChainMITM, "api.example.com", "443"), hdrs: hdrs("CONNECT", "api.example.com", "/"),
			reason: "request_malformed"},
		{name: "TRACE to a host without credential", attrs: requestAttrs(ChainMITM, "other.example.com", "443"), hdrs: hdrs("TRACE", "other.example.com", "/"),
			setup: func(w *world) {
				w.policies.policies[0].Spec.Rules = append(w.policies.policies[0].Spec.Rules, httpsRule(nil, "other.example.com"))
			}, reason: "rule_matched", allowed: true},
		{name: "routes: []", attrs: requestAttrs(ChainMITM, "api.example.com", "443"), hdrs: hdrs("POST", "api.example.com", "/v1/messages"),
			setup: withAPIRoutes(), reason: "route_not_matched"},
		{name: "path not canonical", attrs: requestAttrs(ChainMITM, "api.example.com", "443"), hdrs: hdrs("POST", "api.example.com", "/v1/x/%2e%2e/messages"),
			setup: withAPIRoutes(messagesRoute), reason: "path_not_canonical"},
		{name: "conflicting credentials", attrs: requestAttrs(ChainMITM, "api.example.com", "443"), hdrs: hdrs("GET", "api.example.com", "/"),
			setup: func(w *world) {
				r := httpsRule(nil, "api.example.com")
				r.HTTPS.Effects = replace(v1alpha1.ReplaceHeader{Header: "authorization", CredentialURI: "boxe-secret://k8s.boxe.dev/research/other/k"})
				w.policies.policies[0].Spec.Rules = append(w.policies.policies[0].Spec.Rules, r)
			}, reason: "policy_rejected"},
		{name: "policy unknown", attrs: requestAttrs(ChainMITM, "api.example.com", "443"), hdrs: hdrs("GET", "api.example.com", "/"),
			setup: func(w *world) { w.policies.err = context.Canceled }, reason: "policy_unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newCredHarness(t)
			if tc.setup != nil {
				tc.setup(h.w)
			}
			resp := h.srv.handle(context.Background(), tc.attrs, tc.hdrs)
			if len(h.creds.calls) != 0 {
				t.Fatalf("provider called: %+v", h.creds.calls)
			}
			if len(setHeaders(resp)) != 0 {
				t.Fatalf("headers set: %v", setHeaders(resp))
			}
			if (resp.GetImmediateResponse() == nil) != tc.allowed {
				t.Fatalf("allowed %v: %v", !tc.allowed, resp)
			}
			evs := h.events(t)
			want := map[string]any{"reason": tc.reason}
			if tc.credEv {
				want["credential.injected"] = false
				want["credential.type"] = "replaceHeaders"
			} else {
				want["credential"] = nil
			}
			expectFields(t, evs[0], want)
			h.noLeak(t, resp, evs)
		})
	}
}

// D43: an Audit policy's would-deny request (a route miss) is forwarded,
// but no credential is fetched or injected; a request its route matches is
// injected as in Enforce.
func TestCredentialAuditWouldDeny(t *testing.T) {
	for _, path := range []string{"/v1/admin", "/v1/x/%2e%2e/messages"} {
		h := newCredHarness(t)
		h.w.policies.policies[0].Spec.EnforcementMode = v1alpha1.EnforcementModeAudit
		withAPIRoutes(messagesRoute)(h.w)
		resp := h.srv.handle(context.Background(), requestAttrs(ChainMITM, "api.example.com", "443"), hdrs("POST", "api.example.com", path))
		if resp.GetImmediateResponse() != nil {
			t.Fatalf("%s: refused in Audit: %v", path, resp)
		}
		if len(setHeaders(resp)) != 0 || len(h.creds.calls) != 0 {
			t.Fatalf("%s: would-deny request got a credential: sets %v, calls %+v", path, setHeaders(resp), h.creds.calls)
		}
		evs := h.events(t)
		expectFields(t, evs[0], map[string]any{"decision": "allow", "would_deny": true, "mode": "Audit", "credential": nil})
		h.noLeak(t, resp, evs)
	}
	h := newCredHarness(t)
	h.w.policies.policies[0].Spec.EnforcementMode = v1alpha1.EnforcementModeAudit
	withAPIRoutes(messagesRoute)(h.w)
	resp := h.srv.handle(context.Background(), requestAttrs(ChainMITM, "api.example.com", "443"), hdrs("POST", "api.example.com", "/v1/messages"))
	if sets := setHeaders(resp); len(sets) != 1 || string(sets[0].GetHeader().GetRawValue()) != "Bearer "+testSecret {
		t.Fatalf("Audit, matched route: sets %v", sets)
	}
}

func refusal(code codes.Code) error {
	return credprovider.Refuse(code, "refused for %s", apiURI).Status()
}

// TestCredentialFailures holds the gateway to Agent Substrate's mapping:
// NOT_FOUND and PERMISSION_DENIED are 403, UNAVAILABLE and
// DEADLINE_EXCEEDED 503, any other code 403; no provider for the URI is
// 500; an unusable served value is 503.
func TestCredentialFailures(t *testing.T) {
	for _, tc := range []struct {
		name    string
		value   string
		err     error
		nilProv bool
		status  int
		reason  Reason
	}{
		{name: "not found", err: refusal(codes.NotFound), status: 403, reason: ReasonCredentialRefused},
		{name: "permission denied", err: refusal(codes.PermissionDenied), status: 403, reason: ReasonCredentialRefused},
		{name: "invalid argument", err: refusal(codes.InvalidArgument), status: 403, reason: ReasonCredentialRefused},
		{name: "failed precondition", err: refusal(codes.FailedPrecondition), status: 403, reason: ReasonCredentialRefused},
		{name: "not the gateway", err: refusal(codes.Unauthenticated), status: 403, reason: ReasonCredentialRefused},
		{name: "not a status", err: errors.New("boom"), status: 403, reason: ReasonCredentialRefused},
		{name: "unavailable", err: refusal(codes.Unavailable), status: 503, reason: ReasonCredentialUnavailable},
		{name: "deadline", err: refusal(codes.DeadlineExceeded), status: 503, reason: ReasonCredentialUnavailable},
		{name: "provider not registered", err: errProviderUnknown, status: 500, reason: ReasonCredentialProviderUnknown},
		{name: "provider does not serve FetchSecret", err: errProviderRPC, status: 500, reason: ReasonCredentialProviderUnknown},
		{name: "no provider", nilProv: true, status: 500, reason: ReasonCredentialProviderUnknown},
		// A value the gateway cannot write is refused, retryably.
		{name: "served value empty", value: "", status: 503, reason: ReasonCredentialUnavailable},
		{name: "served value only a newline", value: "\r\n", status: 503, reason: ReasonCredentialUnavailable},
		{name: "served value with an inner LF", value: "a\nb", status: 503, reason: ReasonCredentialUnavailable},
		{name: "served value with NUL", value: "a\x00b", status: 503, reason: ReasonCredentialUnavailable},
		{name: "served value with DEL", value: "a\x7fb", status: 503, reason: ReasonCredentialUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newCredHarness(t)
			h.creds.value, h.creds.err = []byte(tc.value), tc.err
			if tc.value == "" && tc.err == nil {
				h.creds.value = nil
			}
			if tc.nilProv {
				h.srv.Credentials = nil
			}
			resp := h.srv.handle(context.Background(), requestAttrs(ChainMITM, "api.example.com", "443"), hdrs("GET", "api.example.com", "/v1/x"))
			ir := resp.GetImmediateResponse()
			if ir == nil || int(ir.GetStatus().GetCode()) != tc.status || len(ir.GetBody()) != 0 {
				t.Fatalf("response %v, want %d", resp, tc.status)
			}
			if hv := ir.GetHeaders().GetSetHeaders(); len(hv) != 1 || string(hv[0].GetHeader().GetRawValue()) != string(tc.reason) {
				t.Fatalf("refusal headers %v", hv)
			}
			evs := h.events(t)
			if len(evs) != 1 {
				t.Fatalf("%d events", len(evs))
			}
			expectFields(t, evs[0], map[string]any{"decision": "deny", "reason": string(tc.reason), "verdict": "Inspect",
				"policy.name": "coding", "rule.index": 0, "credential.type": "replaceHeaders", "credential.injected": false,
				"credential.headers.authorization.credential_uri": apiURI})
			if _, has := evs[0]["credential"].(map[string]any)["failure"]; has {
				t.Fatalf("event names a failure: %v", evs[0]["credential"])
			}
			h.noLeak(t, resp, evs)
			if got := testutil.ToFloat64(h.metrics.Fetches.WithLabelValues(strconv.Itoa(tc.status))); got != 1 {
				t.Fatalf("metric for %d = %v", tc.status, got)
			}
		})
	}
}

// TestCredentialValueSanitized: as Agent Substrate, the gateway trims
// trailing CR and LF from a served value and writes the rest.
func TestCredentialValueSanitized(t *testing.T) {
	for _, v := range []string{testSecret + "\n", testSecret + "\r\n", testSecret + "\n\n"} {
		h := newCredHarness(t)
		h.creds.value = []byte(v)
		resp := h.srv.handle(context.Background(), requestAttrs(ChainMITM, "api.example.com", "443"), hdrs("GET", "api.example.com", "/v1/x"))
		if sets := setHeaders(resp); len(sets) != 1 || string(sets[0].GetHeader().GetRawValue()) != "Bearer "+testSecret {
			t.Fatalf("%q: sets %v", v, sets)
		}
	}
	// Anything but control characters is written as served.
	if got, err := SanitizeSecret([]byte("sk-é ~\t")); err == nil || got != nil {
		t.Fatalf("tab: %q %v", got, err)
	}
	if got, err := SanitizeSecret([]byte(" sk-é ")); err != nil || string(got) != " sk-é " {
		t.Fatalf("%q %v", got, err)
	}
}

// TestCredentialHeaderRepeated: a header the Guest sent twice is
// overwritten once, every value replaced.
func TestCredentialHeaderRepeated(t *testing.T) {
	h := newCredHarness(t)
	var hv []*corev3.HeaderValue
	for k, v := range hdrs("GET", "api.example.com", "/v1/x") {
		hv = append(hv, &corev3.HeaderValue{Key: k, RawValue: []byte(v)})
	}
	hv = append(hv, &corev3.HeaderValue{Key: "Authorization", RawValue: []byte("Bearer second-placeholder")})
	fields := map[string]any{}
	for k, v := range requestAttrs(ChainMITM, "api.example.com", "443") {
		fields[k] = v
	}
	st, _ := structpb.NewStruct(fields)
	fs := &fakeStream{reqs: []*extprocv3.ProcessingRequest{{
		Request:    &extprocv3.ProcessingRequest_RequestHeaders{RequestHeaders: &extprocv3.HttpHeaders{Headers: &corev3.HeaderMap{Headers: hv}}},
		Attributes: map[string]*structpb.Struct{"envoy.filters.http.ext_proc": st},
	}}}
	if err := h.srv.Process(fs); err != nil {
		t.Fatal(err)
	}
	sets := setHeaders(fs.sent[0])
	if len(sets) != 1 || string(sets[0].GetHeader().GetRawValue()) != "Bearer "+testSecret ||
		sets[0].GetAppendAction() != corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD {
		t.Fatalf("sets %v", sets)
	}
	if len(h.creds.calls) != 1 {
		t.Fatalf("%d fetches", len(h.creds.calls))
	}
}

// fakeProviderClient is one provider's client: it records the request and
// its deadline.
type fakeProviderClient struct {
	req      *credproviderv1.FetchSecretRequest
	awsReq   *credproviderv1.FetchAWSCredentialsRequest
	deadline time.Duration
	resp     *credproviderv1.FetchSecretResponse
	awsResp  *credproviderv1.FetchAWSCredentialsResponse
	err      error
}

func (f *fakeProviderClient) FetchSecret(ctx context.Context, in *credproviderv1.FetchSecretRequest, _ ...grpc.CallOption) (*credproviderv1.FetchSecretResponse, error) {
	f.req = in
	if d, ok := ctx.Deadline(); ok {
		f.deadline = time.Until(d)
	}
	return f.resp, f.err
}

func (f *fakeProviderClient) FetchAWSCredentials(ctx context.Context, in *credproviderv1.FetchAWSCredentialsRequest, _ ...grpc.CallOption) (*credproviderv1.FetchAWSCredentialsResponse, error) {
	f.awsReq = in
	if d, ok := ctx.Deadline(); ok {
		f.deadline = time.Until(d)
	}
	return f.awsResp, f.err
}

// registry is a k8s provider serving both RPCs, an aws provider serving
// FetchAWSCredentials and a third-party provider serving FetchSecret.
func registry() (*ProviderCredentials, map[string]*fakeProviderClient) {
	cs := map[string]*fakeProviderClient{
		"k8s.boxe.dev":      {resp: &credproviderv1.FetchSecretResponse{OpaqueBytes: []byte(testSecret)}},
		"aws.boxe.dev":      {},
		"vault.example.com": {resp: &credproviderv1.FetchSecretResponse{OpaqueBytes: []byte("vault-" + testSecret)}},
	}
	return &ProviderCredentials{Registry: NewProviderRegistry(map[string]*Provider{
		"k8s.boxe.dev":      {Name: "k8s.boxe.dev", Client: cs["k8s.boxe.dev"], RPCs: []string{"FetchSecret", "FetchAWSCredentials"}},
		"aws.boxe.dev":      {Name: "aws.boxe.dev", Client: cs["aws.boxe.dev"], RPCs: []string{"FetchAWSCredentials"}},
		"vault.example.com": {Name: "vault.example.com", Client: cs["vault.example.com"], RPCs: []string{"FetchSecret"}},
	})}, cs
}

// TestProviderRouting (D90, D93): each URI goes to the provider its host
// names, and only with an RPC that provider declares; a host the registry
// does not have, or an RPC its provider does not serve, is refused without
// any call.
func TestProviderRouting(t *testing.T) {
	p, cs := registry()
	const sbx = "spiffe://boxe.local/ns/research/sandbox/a"
	v, err := p.Fetch(context.Background(), apiURI, sbx)
	if err != nil || string(v) != testSecret {
		t.Fatalf("%q %v", v, err)
	}
	if r := cs["k8s.boxe.dev"].req; r.GetUri() != apiURI || r.GetSandboxSpiffeId() != sbx {
		t.Fatalf("request %v", r)
	}
	if d := cs["k8s.boxe.dev"].deadline; d <= 0 || d > CredentialTimeout {
		t.Fatalf("deadline %v", d)
	}
	vault := "boxe-secret://vault.example.com/kv/team/openai"
	if v, err := p.Fetch(context.Background(), vault, sbx); err != nil || string(v) != "vault-"+testSecret || cs["vault.example.com"].req.GetUri() != vault {
		t.Fatalf("third-party provider: %q %v", v, err)
	}
	calls := func() int {
		n := 0
		for _, c := range cs {
			if c.req != nil || c.awsReq != nil {
				n++
			}
			c.req, c.awsReq = nil, nil
		}
		return n
	}
	calls()
	for name, c := range map[string]struct {
		uri, rpc string
		want     error
	}{
		"unregistered host":                  {"boxe-secret://evil.example.com/a/b", "FetchSecret", errProviderUnknown},
		"unregistered host, AWS":             {"boxe-secret://evil.example.com/a/b", "FetchAWSCredentials", errProviderUnknown},
		"a host that differs in a label":     {"boxe-secret://k8s.boxe.dev.evil.com/research/a/b", "FetchSecret", errProviderUnknown},
		"not a URI":                          {"k8s.boxe.dev/research/a/b", "FetchSecret", errProviderUnknown},
		"aws provider asked for FetchSecret": {credentialuriAWS, "FetchSecret", errProviderRPC},
		"vault asked for AWS credentials":    {vault, "FetchAWSCredentials", errProviderRPC},
	} {
		var err error
		if c.rpc == "FetchSecret" {
			_, err = p.Fetch(context.Background(), c.uri, sbx)
		} else {
			_, err = p.FetchAWS(context.Background(), AWSRequest{URI: c.uri, SandboxSPIFFEID: sbx})
		}
		if !errors.Is(err, c.want) || credprovider.HTTPStatus(err) != 403 {
			t.Errorf("%s: %v, want %v (403)", name, err, c.want)
		}
		if n := calls(); n != 0 {
			t.Errorf("%s: %d provider calls", name, n)
		}
	}
	if code, reason := refusalOf(errProviderUnknown); code != 500 || reason != ReasonCredentialProviderUnknown {
		t.Errorf("unknown provider: %d %s", code, reason)
	}
	if code, reason := refusalOf(errProviderRPC); code != 500 || reason != ReasonCredentialProviderUnknown {
		t.Errorf("wrong RPC: %d %s", code, reason)
	}
	cs["k8s.boxe.dev"].err = refusal(codes.NotFound)
	if _, err := p.Fetch(context.Background(), apiURI, sbx); credprovider.HTTPStatus(err) != 403 {
		t.Fatalf("refusal: %v", err)
	}
	var none *ProviderCredentials
	if _, err := none.Fetch(context.Background(), apiURI, ""); !errors.Is(err, errRegistryNotLoaded) {
		t.Fatalf("no registry: %v", err)
	}
}

const credentialuriAWS = "boxe-secret://aws.boxe.dev/role/arn:aws:iam::123456789012:role/r"

// TestUnregisteredProviderEvent: through the gateway, a rule naming a
// provider the registry lacks gets 500 credential_provider_unknown, and
// nothing is called or forwarded.
func TestUnregisteredProviderEvent(t *testing.T) {
	h := newCredHarness(t)
	p, cs := registry()
	h.srv.Credentials = p
	h.w.policies.policies[0].Spec.Rules[0].HTTPS.Effects = replace(v1alpha1.ReplaceHeader{Header: "authorization", CredentialURI: "boxe-secret://nobody.example.com/a/b"})
	resp := h.srv.handle(context.Background(), requestAttrs(ChainMITM, "api.example.com", "443"), hdrs("GET", "api.example.com", "/"))
	ir := resp.GetImmediateResponse()
	if ir == nil || ir.GetStatus().GetCode() != 500 || string(ir.GetHeaders().GetSetHeaders()[0].GetHeader().GetRawValue()) != "credential_provider_unknown" {
		t.Fatalf("response %v", resp)
	}
	for n, c := range cs {
		if c.req != nil {
			t.Errorf("provider %s called", n)
		}
	}
	expectFields(t, h.events(t)[0], map[string]any{"decision": "deny", "reason": "credential_provider_unknown",
		"credential.headers.authorization.provider": "nobody.example.com"})
	if got := testutil.ToFloat64(h.metrics.Fetches.WithLabelValues("500")); got != 1 {
		t.Fatalf("metric %v", got)
	}
}

// TestReplaceHeadersSeveral (D92): two headers on one rule, each replaced
// with its own credential in one request, only those the request carries,
// and the first refusal stops the rest.
func TestReplaceHeadersSeveral(t *testing.T) {
	const keyURI = "boxe-secret://vault.example.com/kv/api-key"
	setup := func(t *testing.T) *credHarness {
		h := newCredHarness(t)
		h.w.policies.policies[0].Spec.Rules[0].HTTPS.Effects = replace(
			v1alpha1.ReplaceHeader{Header: "X-Api-Key", CredentialURI: keyURI},
			v1alpha1.ReplaceHeader{Header: "Authorization", Prefix: "Bearer ", CredentialURI: apiURI},
		)
		h.creds.values = map[string][]byte{keyURI: []byte("key-" + testSecret)}
		return h
	}
	t.Run("both present", func(t *testing.T) {
		h := setup(t)
		hd := hdrs("GET", "api.example.com", "/")
		hd["x-api-key"] = "placeholder"
		resp := h.srv.handle(context.Background(), requestAttrs(ChainMITM, "api.example.com", "443"), hd)
		got := map[string]string{}
		for _, s := range setHeaders(resp) {
			got[s.GetHeader().GetKey()] = string(s.GetHeader().GetRawValue())
		}
		if len(got) != 2 || got["authorization"] != "Bearer "+testSecret || got["x-api-key"] != "key-"+testSecret {
			t.Fatalf("set headers %v (%v)", got, resp)
		}
		if len(h.creds.calls) != 2 || h.creds.calls[0].uri != apiURI || h.creds.calls[1].uri != keyURI {
			t.Fatalf("calls %+v, want both, in header order", h.creds.calls)
		}
		evs := h.events(t)
		expectFields(t, evs[0], map[string]any{"decision": "allow", "credential.injected": true,
			"credential.headers.authorization.injected": true, "credential.headers.x-api-key.injected": true,
			"credential.headers.x-api-key.provider": "vault.example.com"})
		h.noLeak(t, resp, evs)
	})
	t.Run("one present: only it is fetched", func(t *testing.T) {
		h := setup(t)
		resp := h.srv.handle(context.Background(), requestAttrs(ChainMITM, "api.example.com", "443"), hdrs("GET", "api.example.com", "/"))
		if sets := setHeaders(resp); len(sets) != 1 || sets[0].GetHeader().GetKey() != "authorization" {
			t.Fatalf("set headers %v", sets)
		}
		if len(h.creds.calls) != 1 || h.creds.calls[0].uri != apiURI {
			t.Fatalf("calls %+v", h.creds.calls)
		}
		expectFields(t, h.events(t)[0], map[string]any{"credential.headers.authorization.injected": true, "credential.headers.x-api-key.injected": false})
	})
	t.Run("the first refusal stops the rest", func(t *testing.T) {
		h := setup(t)
		h.creds.err = refusal(codes.PermissionDenied)
		hd := hdrs("GET", "api.example.com", "/")
		hd["x-api-key"] = "placeholder"
		resp := h.srv.handle(context.Background(), requestAttrs(ChainMITM, "api.example.com", "443"), hd)
		if ir := resp.GetImmediateResponse(); ir == nil || ir.GetStatus().GetCode() != 403 || len(h.creds.calls) != 1 {
			t.Fatalf("%v, calls %+v", resp, h.creds.calls)
		}
	})
}

// mustCompiled is the credential of the harness's api.example.com rule.
func mustCompiled(t *testing.T, h *credHarness) *policy.Credential {
	t.Helper()
	p := policy.Compile(h.w.policies.policies)
	d := p.DecideRequest(policy.Request{Input: policy.Input{Leg: policy.LegTLS, Host: "api.example.com", Port: 443}, Method: "GET", Path: "/"})
	if d.Credential == nil {
		t.Fatalf("no credential: %+v %v", d, p.Rejections())
	}
	return d.Credential
}
