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
	ref policy.SecretRef
	id  string
}

// fakeCredentials answers every Fetch with value or err, every FetchAWS
// with aws or awsErr, and records calls.
type fakeCredentials struct {
	value []byte
	err   error
	calls []fetchCall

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

func (f *fakeCredentials) Fetch(_ context.Context, ref policy.SecretRef, id string) ([]byte, error) {
	f.calls = append(f.calls, fetchCall{ref, id})
	return f.value, f.err
}

type credHarness struct {
	*harness
	creds   *fakeCredentials
	metrics *CredentialMetrics
	reg     *prometheus.Registry
	log     *bytes.Buffer
}

// newCredHarness gives the world's api.example.com rule (index 0) the
// credential Authorization: "Bearer " + secret anthropic/api-key, and its
// plain.example.com rule (index 2) x-api-key from clear/k.
func newCredHarness(t *testing.T) *credHarness {
	t.Helper()
	h := newHarness(t, true)
	rules := h.w.policies.policies[0].Spec.Rules
	rules[0].HTTPS.Credential = &v1alpha1.Credential{Header: &v1alpha1.HeaderCredential{Name: "Authorization", Prefix: "Bearer ",
		SecretRef: v1alpha1.SecretKeyRef{Name: "anthropic", Key: "api-key"}}}
	rules[2].HTTP.Credential = &v1alpha1.Credential{Header: &v1alpha1.HeaderCredential{Name: "x-api-key",
		SecretRef: v1alpha1.SecretKeyRef{Name: "clear", Key: "k"}}}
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
	want := fetchCall{policy.SecretRef{Namespace: "research", Name: "anthropic", Key: "api-key"}, "spiffe://boxe.local/ns/research/direct/build-7"}
	if len(h.creds.calls) != 1 || h.creds.calls[0] != want {
		t.Fatalf("fetch calls %+v, want %+v", h.creds.calls, want)
	}
	evs := h.events(t)
	expectFields(t, evs[0], map[string]any{"decision": "allow", "reason": "rule_matched", "credential.type": "header",
		"credential.header": "authorization", "credential.injected": true, "credential.failure": nil,
		"credential.secret_ref.namespace": "research", "credential.secret_ref.name": "anthropic", "credential.secret_ref.key": "api-key"})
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
	if h.creds.calls[0].ref.Name != "clear" {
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
				r.HTTPS.Credential = &v1alpha1.Credential{Header: &v1alpha1.HeaderCredential{Name: "authorization", SecretRef: v1alpha1.SecretKeyRef{Name: "other", Key: "k"}}}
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
				want["credential.type"] = "header"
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
	return credprovider.Refuse(reason, "refused for %s", "research/anthropic[api-key]").Status(
		&credproviderv1.SecretKeyReference{Namespace: "research", Name: "anthropic", Key: "api-key"})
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
		{name: "namespace mismatch", err: refusal(credproviderv1.FailureReason_NAMESPACE_MISMATCH), status: 403, reason: ReasonCredentialRefused, failure: "NAMESPACE_MISMATCH"},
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
				"policy.name": "coding", "rule.index": 0, "credential.type": "header", "credential.injected": false,
				"credential.failure": tc.failure, "credential.secret_ref.name": "anthropic"})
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

// ProviderCredentials sends the reference and the Sandbox ID, bounded by
// its timeout.
type fakeProviderClient struct {
	credproviderv1.CredentialProviderServiceClient // FetchAWSCredentials is not used here
	req                                            *credproviderv1.FetchCredentialRequest
	deadline                                       time.Duration
	resp                                           *credproviderv1.FetchCredentialResponse
	err                                            error
}

func (f *fakeProviderClient) FetchCredential(ctx context.Context, in *credproviderv1.FetchCredentialRequest, _ ...grpc.CallOption) (*credproviderv1.FetchCredentialResponse, error) {
	f.req = in
	if d, ok := ctx.Deadline(); ok {
		f.deadline = time.Until(d)
	}
	return f.resp, f.err
}

// FetchAWSCredentials (P3.3) is never called by header injection.
func (f *fakeProviderClient) FetchAWSCredentials(context.Context, *credproviderv1.FetchAWSCredentialsRequest, ...grpc.CallOption) (*credproviderv1.FetchAWSCredentialsResponse, error) {
	return nil, errors.New("not used")
}

func TestProviderCredentials(t *testing.T) {
	c := &fakeProviderClient{resp: &credproviderv1.FetchCredentialResponse{Value: []byte(testSecret)}}
	p := &ProviderCredentials{SecretKeys: c}
	v, err := p.Fetch(context.Background(), policy.SecretRef{Namespace: "research", Name: "anthropic", Key: "api-key"}, "spiffe://boxe.local/ns/research/sandbox/a")
	if err != nil || string(v) != testSecret {
		t.Fatalf("%q %v", v, err)
	}
	sk := c.req.GetReference().GetSecretKey()
	if sk.GetNamespace() != "research" || sk.GetName() != "anthropic" || sk.GetKey() != "api-key" || c.req.GetSandboxSpiffeId() != "spiffe://boxe.local/ns/research/sandbox/a" {
		t.Fatalf("request %v", c.req)
	}
	if c.deadline <= 0 || c.deadline > CredentialTimeout {
		t.Fatalf("deadline %v", c.deadline)
	}
	c.err = refusal(credproviderv1.FailureReason_KEY_NOT_FOUND)
	if _, err := p.Fetch(context.Background(), policy.SecretRef{}, ""); credprovider.HTTPStatus(err) != 403 || failureOf(err) != "KEY_NOT_FOUND" {
		t.Fatalf("refusal: %v", err)
	}
	var none *ProviderCredentials
	if _, err := none.Fetch(context.Background(), policy.SecretRef{}, ""); credprovider.HTTPStatus(err) != 503 || failureOf(err) != failureProviderNotConfig {
		t.Fatalf("no client: %v", err)
	}
}
