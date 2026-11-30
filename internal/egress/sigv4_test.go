package egress

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocfilterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"

	credproviderv1 "github.com/samueltorres/boxe/api/proto/boxe/credprovider/v1"
	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/credprovider"
	"github.com/samueltorres/boxe/internal/policy"
	"github.com/samueltorres/boxe/internal/sigv4"
)

const (
	testRoleARN     = "arn:aws:iam::123456789012:role/research-sandbox"
	testRoleURI     = "boxe-secret://aws.boxe.dev/role/" + testRoleARN
	testStaticURI   = "boxe-secret://k8s.boxe.dev/research/minio"
	testAccessKey   = "ASIAREALKEY0000001"
	testSecretKey   = "real/secret+key-9f2c1e7d0a"
	testSessionTok  = "IQoJb3JpZ2luX2VjEREAL-SESSION-TOKEN-7a1b"
	placeholderKey  = "AKIABOXEPLACEHOLDER"
	placeholderSec  = "boxe-placeholder-not-a-secret"
	testSandboxID   = "spiffe://boxe.local/ns/research/direct/build-7"
	testSandboxUID  = "sbx-uid"
	testSandboxName = "build-7"
)

var realCreds = AWSCredentials{
	Keys:   sigv4.Credentials{AccessKeyID: testAccessKey, SecretAccessKey: testSecretKey, SessionToken: testSessionTok},
	Expire: now.Add(time.Hour),
}

// awsHarness is the credential harness with three more rules: AWS S3, STS
// and DynamoDB in us-east-1 with a role, a custom S3-compatible endpoint with
// static keys, and "*" with a role (for the SDK fixtures' hosts).
func newAWSHarness(t *testing.T) *credHarness {
	t.Helper()
	h := newCredHarness(t)
	h.creds.aws = realCreds
	rules := &h.w.policies.policies[0].Spec.Rules
	roleCred := &v1alpha1.Effects{ResignAWSSigV4: &v1alpha1.ResignAWSSigV4{CredentialURI: testRoleURI}}
	aws := httpsRule(nil, "*.s3.us-east-1.amazonaws.com", "s3.us-east-1.amazonaws.com", "sts.us-east-1.amazonaws.com", "dynamodb.us-east-1.amazonaws.com")
	aws.HTTPS.Effects = roleCred
	store := httpsRule(nil, "store.example.com")
	store.HTTPS.Effects = &v1alpha1.Effects{ResignAWSSigV4: &v1alpha1.ResignAWSSigV4{
		CredentialURI: testStaticURI, Endpoint: &v1alpha1.AWSEndpoint{Region: "us-east-1", Service: "s3"}}}
	any := httpsRule(nil, "*")
	any.HTTPS.Effects = roleCred
	*rules = append(*rules, aws, store, any)
	h.srv.AWSCache = &AWSCache{}
	return h
}

// guestRequest is what the Guest's SDK sends: signed with Placeholder keys.
type guestRequest struct {
	method, host, path string
	headers            []sigv4.Header
	body               []byte
}

// guestSign signs a request as an AWS SDK in the Guest would, with the
// Placeholder keys. hash is x-amz-content-sha256 ("" for none); the SDK's
// signer also signs it when set.
func guestSign(t *testing.T, method, rawURL, service, region, hash string, body []byte, extra ...string) guestRequest {
	t.Helper()
	r, err := http.NewRequest(method, rawURL, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i+1 < len(extra); i += 2 {
		r.Header.Set(extra[i], extra[i+1])
	}
	payload := hash
	if hash != "" {
		r.Header.Set("X-Amz-Content-Sha256", hash)
	} else {
		sum := sha256.Sum256(body)
		payload = hex.EncodeToString(sum[:])
	}
	if r.Header.Get("Content-Length") == "none" {
		// Sent without a length (chunked, or HTTP/2 without one).
		r.Header.Del("Content-Length")
		r.ContentLength = -1
	} else if len(body) > 0 {
		r.Header.Set("Content-Length", fmt.Sprint(len(body)))
	}
	if err := v4.NewSigner().SignHTTP(context.Background(), aws.Credentials{AccessKeyID: placeholderKey, SecretAccessKey: placeholderSec},
		r, payload, service, region, now.Add(-30*time.Second)); err != nil {
		t.Fatal(err)
	}
	g := guestRequest{method: method, host: r.URL.Host, path: r.URL.RequestURI(), body: body}
	if r.URL.RawQuery == "" && strings.HasSuffix(rawURL, "?") {
		g.path += "?"
	}
	for _, k := range slices.Sorted(func(yield func(string) bool) {
		for k := range r.Header {
			if !yield(k) {
				return
			}
		}
	}) {
		for _, v := range r.Header[k] {
			g.headers = append(g.headers, sigv4.Header{Name: strings.ToLower(k), Value: v})
		}
	}
	return g
}

// scriptStream plays Envoy: the request headers, then the buffered body
// if (and only if) the headers response asked for it.
type scriptStream struct {
	grpc.ServerStream
	headers *extprocv3.ProcessingRequest
	body    *extprocv3.ProcessingRequest
	n       int
	sent    []*extprocv3.ProcessingResponse
}

func (s *scriptStream) Context() context.Context { return context.Background() }
func (s *scriptStream) Recv() (*extprocv3.ProcessingRequest, error) {
	s.n++
	switch {
	case s.n == 1:
		return s.headers, nil
	case s.n == 2 && len(s.sent) == 1 && s.sent[0].GetModeOverride() != nil && s.body != nil:
		return s.body, nil
	}
	return nil, io.EOF
}
func (s *scriptStream) Send(r *extprocv3.ProcessingResponse) error {
	s.sent = append(s.sent, r)
	return nil
}

func attrsStruct(m map[string]string) map[string]*structpb.Struct {
	f := map[string]any{}
	for k, v := range m {
		f[k] = v
	}
	st, _ := structpb.NewStruct(f)
	return map[string]*structpb.Struct{"envoy.filters.http.ext_proc": st}
}

// run sends g through Process as Envoy would and returns every response.
func (h *credHarness) run(t *testing.T, g guestRequest, extra ...sigv4.Header) []*extprocv3.ProcessingResponse {
	t.Helper()
	hm := &corev3.HeaderMap{}
	add := func(k, v string) { hm.Headers = append(hm.Headers, &corev3.HeaderValue{Key: k, RawValue: []byte(v)}) }
	add(":method", g.method)
	add(":scheme", "https")
	add(":authority", g.host)
	add(":path", g.path)
	add("x-request-id", "req-1")
	for _, x := range append(slices.Clone(g.headers), extra...) {
		add(x.Name, x.Value)
	}
	st := &scriptStream{headers: &extprocv3.ProcessingRequest{
		Request:    &extprocv3.ProcessingRequest_RequestHeaders{RequestHeaders: &extprocv3.HttpHeaders{Headers: hm, EndOfStream: len(g.body) == 0}},
		Attributes: attrsStruct(requestAttrs(ChainMITM, g.host, "443")),
	}}
	if len(g.body) > 0 {
		st.body = &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestBody{
			RequestBody: &extprocv3.HttpBody{Body: g.body, EndOfStream: true}}}
	}
	if err := h.srv.Process(st); err != nil {
		t.Fatalf("Process: %v", err)
	}
	return st.sent
}

// applied is the request as it leaves Envoy: g's headers with every
// mutation of the responses applied in order, as name: value lines.
func applied(g guestRequest, sent []*extprocv3.ProcessingResponse) []string {
	hs := append([]sigv4.Header{{Name: "x-request-id", Value: "req-1"}}, g.headers...)
	for _, r := range sent {
		var mut *extprocv3.HeaderMutation
		switch {
		case r.GetRequestHeaders() != nil:
			mut = r.GetRequestHeaders().GetResponse().GetHeaderMutation()
		case r.GetRequestBody() != nil:
			mut = r.GetRequestBody().GetResponse().GetHeaderMutation()
		}
		var m sigv4.Mutation
		for _, s := range mut.GetSetHeaders() {
			m.Set = append(m.Set, sigv4.Header{Name: s.GetHeader().GetKey(), Value: string(s.GetHeader().GetRawValue())})
		}
		m.Remove = mut.GetRemoveHeaders()
		hs = m.Apply(hs)
	}
	out := make([]string, 0, len(hs))
	for _, h := range hs {
		out = append(out, strings.ToLower(h.Name)+": "+h.Value)
	}
	slices.Sort(out)
	return out
}

// sdkFixture mirrors internal/sigv4/sdk_test.go's fixtures: requests the
// Go, Python and JavaScript SDKs made with Placeholder keys, and with real
// keys at a known time.
type sdkFixture struct {
	SDK   string `json:"sdk"`
	Cases []struct {
		Name  string         `json:"name"`
		Real  sdkCredentials `json:"real_credentials"`
		Guest sdkRequest     `json:"placeholder"`
		Want  sdkRequest     `json:"real"`
	} `json:"cases"`
}

type sdkCredentials struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	SessionToken    string `json:"session_token"`
}

type sdkRequest struct {
	Method  string      `json:"method"`
	URL     string      `json:"url"`
	Headers [][2]string `json:"headers"`
	Body    string      `json:"body_base64"`
}

func (r sdkRequest) guest(t *testing.T) guestRequest {
	t.Helper()
	rest, _ := strings.CutPrefix(r.URL, "https://")
	i := strings.IndexAny(rest, "/?")
	g := guestRequest{method: r.Method, host: rest, path: "/"}
	if i >= 0 {
		g.host, g.path = rest[:i], rest[i:]
		if g.path[0] == '?' {
			g.path = "/" + g.path
		}
	}
	for _, h := range r.Headers {
		g.headers = append(g.headers, sigv4.Header{Name: strings.ToLower(h[0]), Value: h[1]})
	}
	g.body, _ = base64.StdEncoding.DecodeString(r.Body)
	return g
}

// TestSigV4SDKRoundTrip runs every SDK fixture through the ext_proc as
// Envoy would: the request that leaves the gateway (every mutation
// applied, signing last) is header for header what the SDK itself sent with
// the real keys. Requests with a payload hash header stream (one headers
// response, no body asked for); the others ask for the buffered body and
// are signed in the body response.
func TestSigV4SDKRoundTrip(t *testing.T) {
	files, _ := filepath.Glob("../sigv4/testdata/sdk/*.json")
	if len(files) != 3 {
		t.Fatalf("fixtures %v", files)
	}
	modes := map[string]int{}
	for _, file := range files {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var f sdkFixture
		if err := json.Unmarshal(b, &f); err != nil {
			t.Fatal(err)
		}
		for _, c := range f.Cases {
			t.Run(f.SDK+"/"+c.Name, func(t *testing.T) {
				h := newAWSHarness(t)
				h.creds.aws = AWSCredentials{Keys: sigv4.Credentials{AccessKeyID: c.Real.AccessKeyID, SecretAccessKey: c.Real.SecretAccessKey,
					SessionToken: c.Real.SessionToken}}
				if c.Real.SessionToken != "" {
					h.creds.aws.Expire = now.Add(time.Hour)
				}
				want := c.Want.guest(t)
				for _, x := range want.headers {
					if x.Name == "x-amz-date" {
						at, err := time.Parse("20060102T150405Z", x.Value)
						if err != nil {
							t.Fatal(err)
						}
						h.srv.Now = func() time.Time { return at }
					}
				}
				g := c.Guest.guest(t)
				sent := h.run(t, g)
				if ir := sent[len(sent)-1].GetImmediateResponse(); ir != nil {
					t.Fatalf("refused: %v (%v)", ir, h.events(t))
				}
				hasHash := false
				for _, x := range g.headers {
					hasHash = hasHash || x.Name == "x-amz-content-sha256"
				}
				switch {
				case len(sent) == 1:
					if hasHash == false && len(g.body) > 0 {
						t.Fatalf("a body without a payload hash streamed")
					}
					if sent[0].GetModeOverride() != nil {
						t.Fatal("mode override on a streamed request")
					}
					modes["stream"]++
				case len(sent) == 2:
					if hasHash {
						t.Fatalf("a request with a payload hash was buffered")
					}
					if !proto.Equal(sent[0].GetModeOverride(), &extprocfilterv3.ProcessingMode{RequestBodyMode: extprocfilterv3.ProcessingMode_BUFFERED}) {
						t.Fatalf("mode override %v", sent[0].GetModeOverride())
					}
					// The headers response sets nothing and removes the
					// Guest's signature; the new one comes with the body.
					hm := sent[0].GetRequestHeaders().GetResponse().GetHeaderMutation()
					if len(hm.GetSetHeaders()) != 0 || !slices.Contains(hm.GetRemoveHeaders(), "authorization") {
						t.Fatalf("headers response %v", hm)
					}
					modes["buffer"]++
				default:
					t.Fatalf("%d responses", len(sent))
				}
				exp := append([]string(nil), "x-request-id: req-1")
				for _, x := range want.headers {
					exp = append(exp, x.Name+": "+x.Value)
				}
				exp = slices.DeleteFunc(exp, func(s string) bool { return s == "x-request-id: req-1" })
				slices.Sort(exp)
				if got := applied(g, sent); !slices.Equal(got, exp) {
					t.Fatalf("the request leaving the gateway differs from the SDK's\n got: %q\nwant: %q", got, exp)
				}
				evs := h.events(t)
				if len(evs) != 1 {
					t.Fatalf("%d events", len(evs))
				}
				body := "stream"
				if len(sent) == 2 {
					body = "buffer"
				}
				expectFields(t, evs[0], map[string]any{"decision": "allow", "reason": "rule_matched", "credential.type": "resignAwsSigV4",
					"credential.injected": true, "credential.body": body, "credential.credential_uri": testRoleURI, "credential.provider": "aws.boxe.dev", "credential.failure": nil})
				if len(h.creds.awsCalls) != 1 {
					t.Fatalf("%d provider calls", len(h.creds.awsCalls))
				}
				leak := []string{c.Real.SecretAccessKey}
				if c.Real.SessionToken != "" {
					leak = append(leak, c.Real.SessionToken)
				}
				h.noLeakAWS(t, sent, evs, leak...)
			})
		}
	}
	if modes["stream"] == 0 || modes["buffer"] == 0 {
		t.Fatalf("modes %v: want both", modes)
	}
	t.Logf("body modes %v", modes)
}

// TestSigV4Request covers the gateway's own decisions around signing.
func TestSigV4Request(t *testing.T) {
	bucket := "https://bk.s3.us-east-1.amazonaws.com/key"
	sts := "https://sts.us-east-1.amazonaws.com/"
	form := []byte("Action=GetCallerIdentity&Version=2011-06-15")
	t.Run("payload hash: streamed, signed with the provider's credentials as the last mutation", func(t *testing.T) {
		h := newAWSHarness(t)
		g := guestSign(t, "PUT", bucket, "s3", "us-east-1", sigv4.UnsignedPayload, []byte("data"), "Expect", "100-continue")
		sent := h.run(t, g)
		if len(sent) != 1 || sent[0].GetImmediateResponse() != nil || sent[0].GetModeOverride() != nil {
			t.Fatalf("responses %v", sent)
		}
		got := applied(g, sent)
		auth := ""
		for _, l := range got {
			if strings.HasPrefix(l, "authorization: ") {
				auth = l
			}
		}
		if !strings.Contains(auth, "Credential="+testAccessKey+"/20261128/us-east-1/s3/aws4_request") ||
			!strings.Contains(auth, "x-amz-security-token") || strings.Contains(auth, "expect") ||
			!slices.Contains(got, "x-amz-security-token: "+testSessionTok) || !slices.Contains(got, "x-amz-date: 20261128T120000Z") ||
			slices.ContainsFunc(got, func(s string) bool { return strings.HasPrefix(s, "x-request-id") }) {
			t.Fatalf("request leaving %q", got)
		}
		// Verify independently: the SDK signing the outgoing request with
		// the real keys at the gateway's time gives the same Authorization.
		r, _ := http.NewRequest("PUT", bucket, bytes.NewReader([]byte("data")))
		r.Header.Set("X-Amz-Content-Sha256", sigv4.UnsignedPayload)
		r.Header.Set("Content-Length", "4")
		_ = v4.NewSigner().SignHTTP(context.Background(), aws.Credentials{AccessKeyID: testAccessKey, SecretAccessKey: testSecretKey, SessionToken: testSessionTok},
			r, sigv4.UnsignedPayload, "s3", "us-east-1", now)
		if want := "authorization: " + r.Header.Get("Authorization"); auth != want {
			t.Fatalf("Authorization\n got %s\nwant %s", auth, want)
		}
		want := AWSRequest{URI: testRoleURI, SandboxSPIFFEID: testSandboxID, SandboxName: testSandboxName, SandboxUID: testSandboxUID}
		if len(h.creds.awsCalls) != 1 || h.creds.awsCalls[0] != want {
			t.Fatalf("provider calls %+v, want %+v (Sandbox from the tunnel's certificate)", h.creds.awsCalls, want)
		}
		evs := h.events(t)
		expectFields(t, evs[0], map[string]any{"decision": "allow", "credential.body": "stream", "credential.injected": true, "credential.cached": nil})
		h.noLeakAWS(t, sent, evs, testSecretKey, testSessionTok)
	})
	t.Run("no payload hash: buffered, signed over the body", func(t *testing.T) {
		h := newAWSHarness(t)
		g := guestSign(t, "POST", sts, "sts", "us-east-1", "", form, "Content-Type", "application/x-www-form-urlencoded")
		sent := h.run(t, g)
		if len(sent) != 2 || sent[1].GetRequestBody() == nil {
			t.Fatalf("responses %v", sent)
		}
		got := applied(g, sent)
		r, _ := http.NewRequest("POST", sts, bytes.NewReader(form))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Content-Length", fmt.Sprint(len(form)))
		sum := sha256.Sum256(form)
		_ = v4.NewSigner().SignHTTP(context.Background(), aws.Credentials{AccessKeyID: testAccessKey, SecretAccessKey: testSecretKey, SessionToken: testSessionTok},
			r, hex.EncodeToString(sum[:]), "sts", "us-east-1", now)
		if !slices.Contains(got, "authorization: "+r.Header.Get("Authorization")) {
			t.Fatalf("request leaving %q, want Authorization %s", got, r.Header.Get("Authorization"))
		}
		evs := h.events(t)
		if len(evs) != 1 {
			t.Fatalf("%d events, want one, written when signed", len(evs))
		}
		expectFields(t, evs[0], map[string]any{"decision": "allow", "credential.body": "buffer", "credential.injected": true})
		h.noLeakAWS(t, sent, evs, testSecretKey, testSessionTok)
	})
	t.Run("no payload hash and no body: streamed with the empty hash", func(t *testing.T) {
		h := newAWSHarness(t)
		g := guestSign(t, "GET", "https://sts.us-east-1.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15", "sts", "us-east-1", "", nil)
		if sent := h.run(t, g); len(sent) != 1 || sent[0].GetModeOverride() != nil || sent[0].GetImmediateResponse() != nil {
			t.Fatalf("responses %v", sent)
		}
	})
	t.Run("custom endpoint: scope must equal the rule's", func(t *testing.T) {
		h := newAWSHarness(t)
		g := guestSign(t, "GET", "https://store.example.com/bk/key", "s3", "us-east-1", sigv4.EmptySHA256, nil)
		if sent := h.run(t, g); sent[0].GetImmediateResponse() != nil {
			t.Fatalf("refused %v", sent[0])
		}
		want := AWSRequest{URI: testStaticURI, SandboxSPIFFEID: testSandboxID, SandboxName: testSandboxName, SandboxUID: testSandboxUID}
		if h.creds.awsCalls[0] != want {
			t.Fatalf("call %+v, want %+v", h.creds.awsCalls[0], want)
		}
		expectFields(t, h.events(t)[0], map[string]any{"credential.credential_uri": testStaticURI, "credential.provider": "k8s.boxe.dev",
			"credential.headers": nil})
		g = guestSign(t, "GET", "https://store.example.com/bk/key", "s3", "eu-west-1", sigv4.EmptySHA256, nil)
		h.expectRefused(t, g, 400, "sigv4_invalid", "SIGV4_HOST_MISMATCH")
	})

	// Every Parse refusal: 400 with its reason in the event, no provider
	// call, nothing forwarded (D9, D10).
	signed := guestSign(t, "GET", bucket, "s3", "us-east-1", sigv4.EmptySHA256, nil)
	mod := func(f func(g *guestRequest)) guestRequest {
		g := signed
		g.headers = slices.Clone(signed.headers)
		f(&g)
		return g
	}
	setHeader := func(name, value string) func(*guestRequest) {
		return func(g *guestRequest) {
			for i := range g.headers {
				if g.headers[i].Name == name {
					g.headers[i].Value = value
				}
			}
		}
	}
	auth := ""
	for _, x := range signed.headers {
		if x.Name == "authorization" {
			auth = x.Value
		}
	}
	for _, c := range []struct {
		name    string
		g       guestRequest
		failure string
	}{
		{"no Authorization", mod(func(g *guestRequest) {
			g.headers = slices.DeleteFunc(g.headers, func(x sigv4.Header) bool { return x.Name == "authorization" })
		}), "SIGV4_NO_AUTHORIZATION"},
		{"SigV2", mod(setHeader("authorization", "AWS "+placeholderKey+":c2lnbmF0dXJl")), "SIGV4_ALGORITHM"},
		{"SigV4A", mod(setHeader("authorization", strings.Replace(auth, "AWS4-HMAC-SHA256", "AWS4-ECDSA-P256-SHA256", 1))), "SIGV4_SIGV4A"},
		{"malformed", mod(setHeader("authorization", "AWS4-HMAC-SHA256 Credential=x")), "SIGV4_MALFORMED_AUTHORIZATION"},
		{"chunk-signed upload", mod(setHeader("x-amz-content-sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD")), "SIGV4_STREAMING_SIGNED"},
		{"bad payload hash", mod(setHeader("x-amz-content-sha256", "nope")), "SIGV4_PAYLOAD_HASH"},
		{"presigned", mod(func(g *guestRequest) { g.path += "?X-Amz-Signature=abc" }), "SIGV4_PRESIGNED"},
		{"presigned URL (no Authorization)", mod(func(g *guestRequest) {
			g.path += "?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=" + placeholderKey + "%2F20261128%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Signature=abc"
			g.headers = slices.DeleteFunc(g.headers, func(x sigv4.Header) bool { return x.Name == "authorization" })
		}), "SIGV4_PRESIGNED"},
		{"raw + in the query (D9)", mod(func(g *guestRequest) { g.path += "?a=b+c" }), "SIGV4_PATH"},
		{"signed header missing", mod(func(g *guestRequest) {
			g.headers = slices.DeleteFunc(g.headers, func(x sigv4.Header) bool { return x.Name == "x-amz-content-sha256" })
			g.headers = append(g.headers, sigv4.Header{Name: "x-amz-content-sha256", Value: sigv4.EmptySHA256})
			setHeader("authorization", strings.Replace(auth, ", Signature=", ";zz-gone, Signature=", 1))(g)
		}), "SIGV4_HEADER"},
		{"scope region not the host's (D10)", guestSign(t, "GET", bucket, "s3", "eu-west-1", sigv4.EmptySHA256, nil), "SIGV4_HOST_MISMATCH"},
		{"scope service not the host's", guestSign(t, "GET", bucket, "sts", "us-east-1", sigv4.EmptySHA256, nil), "SIGV4_HOST_MISMATCH"},
		{"global S3 endpoint outside us-east-1 (D10)", guestSign(t, "GET", "https://bk.s3.amazonaws.com/k", "s3", "eu-west-1", sigv4.EmptySHA256, nil), "SIGV4_HOST_MISMATCH"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newAWSHarness(t)
			h.expectRefused(t, c.g, 400, "sigv4_invalid", c.failure)
			if len(h.creds.awsCalls) != 0 {
				t.Fatalf("provider called for a refused request")
			}
		})
	}
	t.Run("TRACE and CONNECT-like methods on an awsSigV4 host: route denial, no provider call (D59)", func(t *testing.T) {
		for _, m := range []string{"TRACE", "trace"} {
			h := newAWSHarness(t)
			sent := h.run(t, guestSign(t, m, bucket, "s3", "us-east-1", sigv4.EmptySHA256, nil))
			if ir := sent[0].GetImmediateResponse(); ir.GetStatus().GetCode() != 403 || len(h.creds.awsCalls) != 0 {
				t.Fatalf("%s: %v, %d calls", m, sent, len(h.creds.awsCalls))
			}
			expectFields(t, h.events(t)[0], map[string]any{"decision": "deny", "reason": "route_not_matched", "credential": nil})
		}
	})
	t.Run("the Guest signed x-request-id, which the gateway removes", func(t *testing.T) {
		h := newAWSHarness(t)
		g := guestSign(t, "GET", bucket, "s3", "us-east-1", sigv4.EmptySHA256, nil, "X-Request-Id", "guest-id")
		g.headers = slices.DeleteFunc(g.headers, func(x sigv4.Header) bool { return x.Name == "x-request-id" })
		h.expectRefused(t, g, 400, "sigv4_invalid", "SIGV4_HEADER")
	})

	t.Run("body over the cap by Content-Length: 413 before any provider call", func(t *testing.T) {
		h := newAWSHarness(t)
		h.srv.SigV4BodyLimit = 16
		g := guestSign(t, "POST", sts, "sts", "us-east-1", "", form)
		h.expectRefused(t, g, 413, "body_too_large", "BODY_TOO_LARGE")
		if len(h.creds.awsCalls) != 0 {
			t.Fatal("provider called")
		}
		// At the cap exactly it is buffered.
		h.srv.SigV4BodyLimit = len(form)
		if sent := h.run(t, g); len(sent) != 2 || sent[1].GetImmediateResponse() != nil {
			t.Fatalf("at the cap: %v", sent)
		}
	})
	t.Run("a payload hash streams a body of any size", func(t *testing.T) {
		h := newAWSHarness(t)
		h.srv.SigV4BodyLimit = 16
		big := bytes.Repeat([]byte("x"), 4096)
		sum := sha256.Sum256(big)
		g := guestSign(t, "PUT", bucket, "s3", "us-east-1", hex.EncodeToString(sum[:]), big)
		if sent := h.run(t, g); len(sent) != 1 || sent[0].GetImmediateResponse() != nil {
			t.Fatalf("responses %v", sent)
		}
	})
	t.Run("a buffered body over the cap (no Content-Length): 413", func(t *testing.T) {
		h := newAWSHarness(t)
		h.srv.SigV4BodyLimit = 16
		g := guestSign(t, "POST", sts, "sts", "us-east-1", "", form, "Content-Length", "none")
		sent := h.run(t, g)
		if len(sent) != 2 || sent[1].GetImmediateResponse().GetStatus().GetCode() != 413 {
			t.Fatalf("responses %v", sent)
		}
		expectFields(t, h.events(t)[0], map[string]any{"decision": "deny", "reason": "body_too_large", "credential.failure": "BODY_TOO_LARGE"})
	})
	t.Run("a stream that ends before the body: nothing forwarded, no event", func(t *testing.T) {
		h := newAWSHarness(t)
		g := guestSign(t, "POST", sts, "sts", "us-east-1", "", form)
		hm := &corev3.HeaderMap{}
		for _, x := range append([]sigv4.Header{{Name: ":method", Value: "POST"}, {Name: ":authority", Value: g.host}, {Name: ":path", Value: g.path}}, g.headers...) {
			hm.Headers = append(hm.Headers, &corev3.HeaderValue{Key: x.Name, RawValue: []byte(x.Value)})
		}
		st := &scriptStream{headers: &extprocv3.ProcessingRequest{
			Request:    &extprocv3.ProcessingRequest_RequestHeaders{RequestHeaders: &extprocv3.HttpHeaders{Headers: hm}},
			Attributes: attrsStruct(requestAttrs(ChainMITM, g.host, "443"))}}
		if err := h.srv.Process(st); err != nil {
			t.Fatal(err)
		}
		if len(st.sent) != 1 || st.sent[0].GetModeOverride() == nil {
			t.Fatalf("responses %v", st.sent)
		}
		if evs := h.events(t); len(evs) != 0 {
			t.Fatalf("events %v", evs)
		}
	})

	// Provider outcomes, as for header credentials (D56).
	for _, c := range []struct {
		name    string
		err     error
		served  *AWSCredentials
		status  int
		reason  string
		failure string
	}{
		{"role denied by STS", awsRefusal(credproviderv1.FailureReason_ROLE_DENIED), nil, 403, "credential_refused", "ROLE_DENIED"},
		{"Sandbox not eligible", awsRefusal(credproviderv1.FailureReason_SANDBOX_NOT_ELIGIBLE), nil, 403, "credential_refused", "SANDBOX_NOT_ELIGIBLE"},
		{"session name invalid (D36)", awsRefusal(credproviderv1.FailureReason_SESSION_NAME_INVALID), nil, 403, "credential_refused", "SESSION_NAME_INVALID"},
		{"STS unavailable", awsRefusal(credproviderv1.FailureReason_DEPENDENCY_UNAVAILABLE), nil, 503, "credential_unavailable", "DEPENDENCY_UNAVAILABLE"},
		{"gateway refused as caller", awsRefusal(credproviderv1.FailureReason_CALLER_NOT_EGRESS_GATEWAY), nil, 503, "credential_unavailable", "CALLER_NOT_EGRESS_GATEWAY"},
		{"transport failure", status.Error(codes.Unavailable, "connection refused"), nil, 503, "credential_unavailable", "PROVIDER_ERROR"},
		{"deadline", status.Error(codes.DeadlineExceeded, "context deadline exceeded"), nil, 503, "credential_unavailable", "PROVIDER_ERROR"},
		{"served credentials that cannot sign", nil, &AWSCredentials{Keys: sigv4.Credentials{AccessKeyID: "bad key", SecretAccessKey: testSecretKey}}, 403, "credential_refused", "VALUE_INVALID"},
		{"session token too large for Envoy's header limit", nil, &AWSCredentials{Keys: sigv4.Credentials{AccessKeyID: testAccessKey, SecretAccessKey: testSecretKey,
			SessionToken: strings.Repeat("t", MaxRequestHeaderBytes)}}, 403, "credential_refused", "HEADER_TOO_LARGE"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newAWSHarness(t)
			h.creds.awsErr = c.err
			if c.served != nil {
				h.creds.aws = *c.served
			}
			g := guestSign(t, "GET", bucket, "s3", "us-east-1", sigv4.EmptySHA256, nil)
			h.expectRefused(t, g, c.status, c.reason, c.failure)
			if got := testutil.ToFloat64(h.metrics.Fetches.WithLabelValues(c.failure)); got != 1 {
				t.Errorf("boxe_credential_fetches_total{result=%q} = %v", c.failure, got)
			}
			if h.srv.AWSCache.Len() != 0 {
				t.Errorf("a refusal was cached")
			}
		})
	}
	t.Run("aws provider not registered: 403 credential_provider_unknown (D90)", func(t *testing.T) {
		h := newAWSHarness(t)
		h.srv.Credentials = &ProviderCredentials{Registry: NewProviderRegistry(nil)}
		h.expectRefused(t, guestSign(t, "GET", bucket, "s3", "us-east-1", sigv4.EmptySHA256, nil), 403, "credential_provider_unknown", "PROVIDER_NOT_REGISTERED")
	})
	t.Run("CredentialProviders not listed yet: 503, no call", func(t *testing.T) {
		h := newAWSHarness(t)
		h.srv.Credentials = &ProviderCredentials{Registry: &ProviderRegistry{}}
		h.expectRefused(t, guestSign(t, "GET", bucket, "s3", "us-east-1", sigv4.EmptySHA256, nil), 503, "credential_unavailable", "PROVIDER_REGISTRY_NOT_LOADED")
	})
	t.Run("a provider that does not serve FetchAWSCredentials: 403, no call (D93)", func(t *testing.T) {
		h := newAWSHarness(t)
		p, cs := registry()
		aws, _ := p.Registry.lookup("aws.boxe.dev")
		aws.RPCs = []string{"FetchSecret"}
		h.srv.Credentials = p
		h.expectRefused(t, guestSign(t, "GET", bucket, "s3", "us-east-1", sigv4.EmptySHA256, nil), 403, "credential_refused", "PROVIDER_RPC_NOT_SERVED")
		if cs["aws.boxe.dev"].awsReq != nil {
			t.Error("the provider was called")
		}
	})
	t.Run("a role URI goes to the aws provider, static keys to the k8s one (D93)", func(t *testing.T) {
		h := newAWSHarness(t)
		p, cs := registry()
		cs["aws.boxe.dev"].awsResp = &credproviderv1.FetchAWSCredentialsResponse{AccessKeyId: "AKIAROLE", SecretAccessKey: testSecretKey, SessionToken: testSessionTok}
		cs["k8s.boxe.dev"].awsResp = &credproviderv1.FetchAWSCredentialsResponse{AccessKeyId: "AKIASTATIC", SecretAccessKey: testSecretKey}
		h.srv.Credentials = p
		h.run(t, guestSign(t, "GET", bucket, "s3", "us-east-1", sigv4.EmptySHA256, nil))
		if r := cs["aws.boxe.dev"].awsReq; r.GetUri() != testRoleURI || r.GetSandboxUid() != testSandboxUID || cs["k8s.boxe.dev"].awsReq != nil {
			t.Fatalf("role request %v", r)
		}
		h.run(t, guestSign(t, "GET", "https://store.example.com/bk/k", "s3", "us-east-1", sigv4.EmptySHA256, nil))
		if r := cs["k8s.boxe.dev"].awsReq; r.GetUri() != testStaticURI {
			t.Fatalf("static request %v", r)
		}
		h.events(t)
	})
	t.Run("a tunnel without a Sandbox identity: 503, no call", func(t *testing.T) {
		h := newAWSHarness(t)
		ev := &Event{Credential: &EventCredential{}, Sandbox: &EventSandbox{SPIFFEID: testSandboxID}}
		if _, st, _ := h.srv.awsCredentials(context.Background(), nil, ev); st != 503 || ev.Credential.Failure != failureSandboxIdentity || len(h.creds.awsCalls) != 0 {
			t.Fatalf("status %d failure %s calls %d", st, ev.Credential.Failure, len(h.creds.awsCalls))
		}
	})
}

func awsRefusal(reason credproviderv1.FailureReason) error {
	return credprovider.Refuse(reason, "refused").Status(testRoleURI)
}

// expectRefused runs g and requires a refusal with status and reason, the
// failure in the event, and nothing secret anywhere.
func (h *credHarness) expectRefused(t *testing.T, g guestRequest, code int, reason, failure string) {
	t.Helper()
	sent := h.run(t, g)
	last := sent[len(sent)-1]
	ir := last.GetImmediateResponse()
	if ir == nil || int(ir.GetStatus().GetCode()) != code || len(ir.GetHeaders().GetSetHeaders()) != 1 ||
		string(ir.GetHeaders().GetSetHeaders()[0].GetHeader().GetRawValue()) != reason || len(ir.GetBody()) != 0 {
		t.Fatalf("responses %v, want %d %s", sent, code, reason)
	}
	evs := h.events(t)
	if len(evs) != 1 {
		t.Fatalf("%d events", len(evs))
	}
	expectFields(t, evs[0], map[string]any{"decision": "deny", "reason": reason, "verdict": "Inspect", "credential.type": "resignAwsSigV4",
		"credential.injected": false, "credential.failure": failure})
	h.noLeakAWS(t, sent, evs, testSecretKey, testSessionTok)
}

// noLeakAWS: none of secrets is in an event, the log, the metrics, or a
// refusal to the Guest. (The signing mutation goes to Envoy, which writes
// the session token upstream; it is no response to the Guest.)
func (h *credHarness) noLeakAWS(t *testing.T, sent []*extprocv3.ProcessingResponse, evs []map[string]any, secrets ...string) {
	t.Helper()
	b, _ := json.Marshal(evs)
	mfs, _ := h.reg.Gather()
	mb, _ := json.Marshal(mfs)
	for _, s := range secrets {
		if strings.Contains(string(b), s) || strings.Contains(h.log.String(), s) || strings.Contains(string(mb), s) {
			t.Fatalf("a credential leaked into an event, the log or a metric:\n%s\n%s", b, h.log.String())
		}
		for _, r := range sent {
			if ir := r.GetImmediateResponse(); ir != nil {
				irb, _ := json.Marshal(ir)
				if strings.Contains(string(irb), s) {
					t.Fatalf("a credential is in a refusal: %s", irb)
				}
			}
		}
	}
}

// TestSigV4Cache: role credentials are cached per (reference, SPIFFE ID,
// Sandbox UID), successes only, until expire_time minus 5 minutes; a
// refusal about the Sandbox drops its entries; static keys are never
// cached.
func TestSigV4Cache(t *testing.T) {
	bucket := "https://bk.s3.us-east-1.amazonaws.com/key"
	h := newAWSHarness(t)
	clock := now
	h.srv.Now = func() time.Time { return clock }
	get := func() []*extprocv3.ProcessingResponse {
		return h.run(t, guestSign(t, "GET", bucket, "s3", "us-east-1", sigv4.EmptySHA256, nil))
	}
	get()
	get()
	if len(h.creds.awsCalls) != 1 {
		t.Fatalf("%d provider calls for two requests, want 1", len(h.creds.awsCalls))
	}
	evs := h.events(t)
	expectFields(t, evs[1], map[string]any{"credential.cached": true, "credential.injected": true})
	if evField(evs[0], "credential.cached") != nil {
		t.Fatal("the first request is marked cached")
	}
	// Lapse: at expire_time minus 5 minutes the next request calls again.
	clock = realCreds.Expire.Add(-AWSCacheMargin - time.Second)
	get()
	if len(h.creds.awsCalls) != 1 {
		t.Fatal("refetched before the margin")
	}
	clock = realCreds.Expire.Add(-AWSCacheMargin)
	h.creds.aws.Expire = clock.Add(time.Hour)
	get()
	if len(h.creds.awsCalls) != 2 {
		t.Fatalf("%d calls: not refetched at the margin", len(h.creds.awsCalls))
	}
	// A refusal is never cached, and a refusal about the Sandbox drops its
	// cached credentials: the next request calls (and is refused) again.
	h.creds.awsErr = awsRefusal(credproviderv1.FailureReason_SANDBOX_NOT_ELIGIBLE)
	r := AWSRequest{URI: testRoleURI + "-other", SandboxSPIFFEID: testSandboxID, SandboxName: testSandboxName, SandboxUID: testSandboxUID}
	ev := &Event{Credential: &EventCredential{}, Sandbox: &EventSandbox{SPIFFEID: testSandboxID, SandboxName: testSandboxName, SandboxUID: testSandboxUID}}
	if _, st, _ := h.srv.awsCredentials(context.Background(), &policy.Credential{Type: policy.CredentialAWSSigV4, URI: r.URI}, ev); st != 403 {
		t.Fatalf("status %d", st)
	}
	if h.srv.AWSCache.Len() != 0 {
		t.Fatalf("the Sandbox's entries survived its refusal")
	}
	get()
	if len(h.creds.awsCalls) != 4 {
		t.Fatalf("%d calls", len(h.creds.awsCalls))
	}
	h.events(t)

	// Static keys (no expiry, as the k8s provider serves them): never
	// cached.
	h.creds.awsErr = nil
	h.creds.aws.Expire = time.Time{}
	for range 2 {
		h.run(t, guestSign(t, "GET", "https://store.example.com/bk/k", "s3", "us-east-1", sigv4.EmptySHA256, nil))
	}
	if len(h.creds.awsCalls) != 6 {
		t.Fatalf("%d calls: static keys cached", len(h.creds.awsCalls))
	}
}

func TestAWSCacheKeys(t *testing.T) {
	c := &AWSCache{Max: 2}
	base := AWSRequest{URI: testRoleURI, SandboxSPIFFEID: testSandboxID, SandboxName: testSandboxName, SandboxUID: "uid-1"}
	c.put(base, realCreds, now)
	if _, ok := c.get(base, now); !ok {
		t.Fatal("miss")
	}
	recreated := base
	recreated.SandboxUID = "uid-2"
	if _, ok := c.get(recreated, now); ok {
		t.Fatal("a re-created Sandbox (same SPIFFE ID, new UID) got its predecessor's credentials")
	}
	other := base
	other.SandboxSPIFFEID = "spiffe://boxe.local/ns/other/direct/build-7"
	if _, ok := c.get(other, now); ok {
		t.Fatal("another SPIFFE ID hit")
	}
	otherRole := base
	otherRole.URI += "-2"
	if _, ok := c.get(otherRole, now); ok {
		t.Fatal("another role hit")
	}
	// Credentials inside the margin are not cached at all.
	short := realCreds
	short.Expire = now.Add(AWSCacheMargin)
	c.put(otherRole, short, now)
	if c.Len() != 1 {
		t.Fatalf("len %d", c.Len())
	}
	// The cap: full of live entries, new ones are not cached.
	c.put(recreated, realCreds, now)
	c.put(other, realCreds, now)
	if c.Len() != 2 {
		t.Fatalf("len %d, want the cap", c.Len())
	}
	c.evict(base, false)
	if _, ok := c.get(base, now); ok || c.Len() != 1 {
		t.Fatal("not evicted")
	}
	if s := fmt.Sprintf("%v %+v %#v %s", realCreds, realCreds, realCreds, realCreds); strings.Contains(s, testSecretKey) || strings.Contains(s, testSessionTok) {
		t.Fatalf("AWSCredentials prints its keys: %s", s)
	}
}

func TestAWSCredentialTimeout(t *testing.T) {
	if err := CheckAWSCredentialTimeout(AWSCredentialTimeout); err != nil {
		t.Fatal(err)
	}
	if AWSCredentialTimeout <= credprovider.AWSFetchBound || AWSCredentialTimeout > InnerExtprocTimeout-CredentialMargin {
		t.Fatalf("AWSCredentialTimeout %s", AWSCredentialTimeout)
	}
	for _, bad := range []time.Duration{0, credprovider.AWSFetchBound, InnerExtprocTimeout - CredentialMargin + time.Millisecond, InnerExtprocTimeout} {
		if CheckAWSCredentialTimeout(bad) == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

// TestListenerBodyBuffering: the inner ext_proc filters allow exactly the
// one mode override the gateway sends, and the listener's buffer limit is
// the default cap, or Tables.BodyLimit.
func TestListenerBodyBuffering(t *testing.T) {
	l, err := BuildListener(nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := l.GetPerConnectionBufferLimitBytes().GetValue(); got != DefaultSigV4BodyLimit {
		t.Fatalf("per_connection_buffer_limit_bytes %d, want %d", got, DefaultSigV4BodyLimit)
	}
	n := 0
	for _, fc := range l.GetFilterChains() {
		for _, f := range fc.GetFilters() {
			hcm := &hcmv3.HttpConnectionManager{}
			if f.GetTypedConfig().UnmarshalTo(hcm) != nil {
				continue
			}
			for _, hf := range hcm.GetHttpFilters() {
				ep := &extprocfilterv3.ExternalProcessor{}
				if hf.GetTypedConfig().UnmarshalTo(ep) != nil {
					continue
				}
				n++
				if !ep.GetAllowModeOverride() {
					t.Errorf("%s: mode override not allowed", fc.GetName())
				}
				if pm := ep.GetProcessingMode(); pm.GetRequestBodyMode() != extprocfilterv3.ProcessingMode_NONE {
					t.Errorf("%s: request bodies sent by default", fc.GetName())
				}
			}
		}
	}
	if n != 2 {
		t.Fatalf("%d ext_proc filters", n)
	}
	tables := &Tables{Recent: time.Minute, Retain: time.Hour, BodyLimit: 4 << 20, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	tables.SetLive(nil, nil)
	snap, _ := tables.Current()
	if got := snap.Listener.GetPerConnectionBufferLimitBytes().GetValue(); got != 4<<20 {
		t.Fatalf("Tables.BodyLimit not applied: %d", got)
	}
}
