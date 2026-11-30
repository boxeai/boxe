package egress

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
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

func refusal(reason credproviderv1.FailureReason) error {
	return credprovider.Refuse(reason, "refused for %s", apiURI).Status(apiURI)
}

func TestCredentialFailures(t *testing.T) {
	big := strings.Repeat("a", credprovider.MaxValueBytes)
	for _, tc := range []struct {
		name    string
		value   string
		err     error
		nilProv bool
		hdrs    func(map[string]string)
		stream  bool // send through Process with these raw headers
		status  int
		reason  Reason
		failure string
	}{
		{name: "secret not found", err: refusal(credproviderv1.FailureReason_SECRET_NOT_FOUND), status: 403, reason: ReasonCredentialRefused, failure: "SECRET_NOT_FOUND"},
		{name: "key not found", err: refusal(credproviderv1.FailureReason_KEY_NOT_FOUND), status: 403, reason: ReasonCredentialRefused, failure: "KEY_NOT_FOUND"},
		{name: "not labelled", err: refusal(credproviderv1.FailureReason_SECRET_NOT_ENABLED), status: 403, reason: ReasonCredentialRefused, failure: "SECRET_NOT_ENABLED"},
		{name: "namespace not granted", err: refusal(credproviderv1.FailureReason_NAMESPACE_NOT_GRANTED), status: 403, reason: ReasonCredentialRefused, failure: "NAMESPACE_NOT_GRANTED"},
		{name: "provider not registered", err: errProviderUnknown, status: 403, reason: ReasonCredentialProviderUnknown, failure: "PROVIDER_NOT_REGISTERED"},
		{name: "provider does not serve FetchSecret", err: errProviderRPC, status: 403, reason: ReasonCredentialRefused, failure: "PROVIDER_RPC_NOT_SERVED"},
		{name: "value empty", err: refusal(credproviderv1.FailureReason_VALUE_EMPTY), status: 403, reason: ReasonCredentialRefused, failure: "VALUE_EMPTY"},
		{name: "value invalid", err: refusal(credproviderv1.FailureReason_VALUE_INVALID), status: 403, reason: ReasonCredentialRefused, failure: "VALUE_INVALID"},
		{name: "value too large", err: refusal(credproviderv1.FailureReason_VALUE_TOO_LARGE), status: 403, reason: ReasonCredentialRefused, failure: "VALUE_TOO_LARGE"},
		{name: "reference unsupported", err: refusal(credproviderv1.FailureReason_REFERENCE_UNSUPPORTED), status: 403, reason: ReasonCredentialRefused, failure: "REFERENCE_UNSUPPORTED"},
		{name: "dependency unavailable", err: refusal(credproviderv1.FailureReason_DEPENDENCY_UNAVAILABLE), status: 503, reason: ReasonCredentialUnavailable, failure: "DEPENDENCY_UNAVAILABLE"},
		{name: "dependency timeout", err: refusal(credproviderv1.FailureReason_DEPENDENCY_TIMEOUT), status: 503, reason: ReasonCredentialUnavailable, failure: "DEPENDENCY_TIMEOUT"},
		{name: "not the gateway", err: refusal(credproviderv1.FailureReason_CALLER_NOT_EGRESS_GATEWAY), status: 503, reason: ReasonCredentialUnavailable, failure: "CALLER_NOT_EGRESS_GATEWAY"},
		{name: "transport failure", err: status.Error(codes.Unavailable, "connection refused"), status: 503, reason: ReasonCredentialUnavailable, failure: "PROVIDER_ERROR"},
		{name: "client deadline", err: status.Error(codes.DeadlineExceeded, "context deadline exceeded"), status: 503, reason: ReasonCredentialUnavailable, failure: "PROVIDER_ERROR"},
		{name: "not a status", err: errors.New("boom"), status: 503, reason: ReasonCredentialUnavailable, failure: "PROVIDER_ERROR"},
		{name: "no provider", nilProv: true, status: 503, reason: ReasonCredentialUnavailable, failure: "PROVIDER_NOT_CONFIGURED"},
		// A provider that serves a bad value anyway is refused by the gateway.
		{name: "served value with LF", value: testSecret + "\n", status: 403, reason: ReasonCredentialRefused, failure: "VALUE_INVALID"},
		{name: "served value empty", value: "", status: 403, reason: ReasonCredentialRefused, failure: "VALUE_EMPTY"},
		{name: "served value non-ASCII", value: "sk-é", status: 403, reason: ReasonCredentialRefused, failure: "VALUE_INVALID"},
		{name: "headers over Envoy's limit", value: big, hdrs: func(m map[string]string) {
			m["x-pad"] = strings.Repeat("p", MaxRequestHeaderBytes-len(big))
		}, status: 403, reason: ReasonCredentialRefused, failure: "HEADER_TOO_LARGE"},
		{name: "header repeated", stream: true, status: 403, reason: ReasonCredentialRefused, failure: "HEADER_REPEATED"},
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
			hd := hdrs("GET", "api.example.com", "/v1/x")
			if tc.hdrs != nil {
				tc.hdrs(hd)
			}
			var resp *extprocv3.ProcessingResponse
			if tc.stream {
				var hv []*corev3.HeaderValue
				for k, v := range hd {
					hv = append(hv, &corev3.HeaderValue{Key: k, RawValue: []byte(v)})
				}
				hv = append(hv, &corev3.HeaderValue{Key: "Authorization", RawValue: []byte("Bearer second-placeholder")})
				attrs := requestAttrs(ChainMITM, "api.example.com", "443")
				fields := map[string]any{}
				for k, v := range attrs {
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
				resp = fs.sent[0]
			} else {
				resp = h.srv.handle(context.Background(), requestAttrs(ChainMITM, "api.example.com", "443"), hd)
			}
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
				"credential.failure": tc.failure, "credential.headers.authorization.failure": tc.failure,
				"credential.headers.authorization.credential_uri": apiURI})
			h.noLeak(t, resp, evs)
			if got := testutil.ToFloat64(h.metrics.Fetches.WithLabelValues(tc.failure)); got != 1 {
				t.Fatalf("metric for %s = %v", tc.failure, got)
			}
			if strings.Contains(h.log.String(), "refused for") || strings.Contains(h.log.String(), "connection refused") {
				t.Fatalf("the provider's message was logged: %s", h.log.String())
			}
		})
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
	if code, reason := refusalOf(errProviderUnknown); code != 403 || reason != ReasonCredentialProviderUnknown {
		t.Errorf("unknown provider: %d %s", code, reason)
	}
	if code, reason := refusalOf(errProviderRPC); code != 403 || reason != ReasonCredentialRefused {
		t.Errorf("wrong RPC: %d %s", code, reason)
	}
	cs["k8s.boxe.dev"].err = refusal(credproviderv1.FailureReason_KEY_NOT_FOUND)
	if _, err := p.Fetch(context.Background(), apiURI, sbx); credprovider.HTTPStatus(err) != 403 || failureOf(err) != "KEY_NOT_FOUND" {
		t.Fatalf("refusal: %v", err)
	}
	var none *ProviderCredentials
	if _, err := none.Fetch(context.Background(), apiURI, ""); !errors.Is(err, errRegistryNotLoaded) {
		t.Fatalf("no registry: %v", err)
	}
}

const credentialuriAWS = "boxe-secret://aws.boxe.dev/role/arn:aws:iam::123456789012:role/r"

// TestUnregisteredProviderEvent: through the gateway, a rule naming a
// provider the registry lacks gets 403 credential_provider_unknown, its own
// decision reason, and nothing is called or forwarded.
func TestUnregisteredProviderEvent(t *testing.T) {
	h := newCredHarness(t)
	p, cs := registry()
	h.srv.Credentials = p
	h.w.policies.policies[0].Spec.Rules[0].HTTPS.Effects = replace(v1alpha1.ReplaceHeader{Header: "authorization", CredentialURI: "boxe-secret://nobody.example.com/a/b"})
	resp := h.srv.handle(context.Background(), requestAttrs(ChainMITM, "api.example.com", "443"), hdrs("GET", "api.example.com", "/"))
	ir := resp.GetImmediateResponse()
	if ir == nil || ir.GetStatus().GetCode() != 403 || string(ir.GetHeaders().GetSetHeaders()[0].GetHeader().GetRawValue()) != "credential_provider_unknown" {
		t.Fatalf("response %v", resp)
	}
	for n, c := range cs {
		if c.req != nil {
			t.Errorf("provider %s called", n)
		}
	}
	expectFields(t, h.events(t)[0], map[string]any{"decision": "deny", "reason": "credential_provider_unknown",
		"credential.failure": "PROVIDER_NOT_REGISTERED", "credential.headers.authorization.provider": "nobody.example.com"})
	if got := testutil.ToFloat64(h.metrics.Fetches.WithLabelValues("PROVIDER_NOT_REGISTERED")); got != 1 {
		t.Fatalf("metric %v", got)
	}
}

// TestReplaceHeadersSeveral (D92): two headers on one rule, each replaced
// with its own credential in one request, only those the request carries,
// repeats refused before any fetch, and the header limit counted over all of
// them.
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
	t.Run("a repeat of either refuses before any fetch", func(t *testing.T) {
		h := setup(t)
		st := headerStats{}
		for k, v := range hdrs("GET", "api.example.com", "/") {
			st.add(k, v)
		}
		st.add("x-api-key", "a")
		st.add("X-Api-Key", "b")
		_, code, reason := h.srv.replaceHeaders(context.Background(), mustCompiled(t, h), &Event{Credential: eventReplaceHeaders(mustCompiled(t, h))}, st)
		if code != 403 || reason != ReasonCredentialRefused || len(h.creds.calls) != 0 {
			t.Fatalf("%d %s, calls %+v", code, reason, h.creds.calls)
		}
	})
	t.Run("the first refusal stops the rest", func(t *testing.T) {
		h := setup(t)
		h.creds.err = refusal(credproviderv1.FailureReason_NAMESPACE_NOT_GRANTED)
		hd := hdrs("GET", "api.example.com", "/")
		hd["x-api-key"] = "placeholder"
		resp := h.srv.handle(context.Background(), requestAttrs(ChainMITM, "api.example.com", "443"), hd)
		if ir := resp.GetImmediateResponse(); ir == nil || ir.GetStatus().GetCode() != 403 || len(h.creds.calls) != 1 {
			t.Fatalf("%v, calls %+v", resp, h.creds.calls)
		}
	})
	t.Run("the header limit counts every replaced value", func(t *testing.T) {
		h := setup(t)
		// Each value is servable, and the request fits with either one
		// alone; with both it does not.
		v := strings.Repeat("v", credprovider.MaxValueBytes)
		h.creds.values = map[string][]byte{keyURI: []byte(v), apiURI: []byte(v)}
		hd := hdrs("GET", "api.example.com", "/")
		hd["x-api-key"] = "p"
		hd["x-pad"] = strings.Repeat("p", MaxRequestHeaderBytes-2*len(v)+100)
		resp := h.srv.handle(context.Background(), requestAttrs(ChainMITM, "api.example.com", "443"), hd)
		if ir := resp.GetImmediateResponse(); ir == nil || ir.GetStatus().GetCode() != 403 {
			t.Fatalf("%v", resp)
		}
		expectFields(t, h.events(t)[0], map[string]any{"credential.failure": "HEADER_TOO_LARGE", "credential.injected": false,
			"credential.headers.authorization.injected": false})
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
