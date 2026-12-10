package sigv4

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

var (
	testNow   = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	testCreds = Credentials{AccessKeyID: "AKIAIOSFODNN7EXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", SessionToken: "real-token"}
)

func guestAuth(region, service string, signed ...string) string {
	return placeholderAuth(testNow.Add(-time.Hour), region, service, signed)
}

// s3Get is a minimal signed S3 GET; tests vary it.
func s3Get() Request {
	return Request{
		Method:    "GET",
		Authority: "bucket.s3.us-west-2.amazonaws.com",
		Path:      "/key",
		Headers: []Header{
			{"x-amz-content-sha256", EmptySHA256},
			{"x-amz-date", "20261129T110000Z"},
			{"authorization", guestAuth("us-west-2", "s3", "host", "x-amz-content-sha256", "x-amz-date")},
		},
	}
}

func withHeader(r Request, name, value string) Request {
	r.Headers = append(slices.Clone(r.Headers), Header{name, value})
	return r
}

func replaceHeader(r Request, name, value string) Request {
	var hs []Header
	for _, h := range r.Headers {
		if !strings.EqualFold(h.Name, name) {
			hs = append(hs, h)
		}
	}
	r.Headers = append(hs, Header{name, value})
	return r
}

func TestParseAuthorization(t *testing.T) {
	good := "AWS4-HMAC-SHA256 Credential=AKID/20261129/eu-west-1/sts/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=" + strings.Repeat("ab", 32)
	a, err := parseAuthorization(good)
	if err != nil {
		t.Fatal(err)
	}
	if a.AccessKeyID != "AKID" || a.Scope != (Scope{"20261129", "eu-west-1", "sts"}) ||
		!slices.Equal(a.SignedHeaders, []string{"content-type", "host", "x-amz-date"}) {
		t.Fatalf("got %+v", a)
	}
	// No spaces after the commas is also what some clients send.
	if _, err := parseAuthorization(strings.ReplaceAll(good, ", ", ",")); err != nil {
		t.Fatal(err)
	}

	sig := ", Signature=" + strings.Repeat("0", 64)
	for _, tc := range []struct {
		v    string
		want error
	}{
		{"AWS4-ECDSA-P256-SHA256 Credential=AKID/20261129/s3/aws4_request, SignedHeaders=host;x-amz-date;x-amz-region-set" + sig, ErrSigV4A},
		{"AWS AKID:c2lnbmF0dXJl", ErrAlgorithm},
		{"Bearer x", ErrAlgorithm},
		{"", ErrAlgorithm},
		{"AWS4-HMAC-SHA256", ErrMalformedAuthorization},
		{"AWS4-HMAC-SHA256 Credential=AKID/20261129/us-east-1/s3/aws4_request, SignedHeaders=host", ErrMalformedAuthorization},
		{"AWS4-HMAC-SHA256 Credential=AKID/20261129/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=xyz", ErrMalformedAuthorization},
		{"AWS4-HMAC-SHA256 Credential=AKID/20261129/us-east-1/s3/aws4_request, SignedHeaders=host" + sig + sig, ErrMalformedAuthorization},
		{"AWS4-HMAC-SHA256 Credential=AKID/20261129/us-east-1/s3/aws4_request, SignedHeaders=host, Extra=1" + sig, ErrMalformedAuthorization},
		{"AWS4-HMAC-SHA256 Credential=AKID/20261129/us-east-1/s3/aws5_request, SignedHeaders=host" + sig, ErrMalformedAuthorization},
		{"AWS4-HMAC-SHA256 Credential=AKID/2026112/us-east-1/s3/aws4_request, SignedHeaders=host" + sig, ErrMalformedAuthorization},
		{"AWS4-HMAC-SHA256 Credential=AKID/20261129/US-EAST-1/s3/aws4_request, SignedHeaders=host" + sig, ErrMalformedAuthorization},
		{"AWS4-HMAC-SHA256 Credential=AKID/20261129/us-east-1/aws4_request, SignedHeaders=host" + sig, ErrMalformedAuthorization},
		{"AWS4-HMAC-SHA256 Credential=AKID/20261129/us-east-1/s3/aws4_request, SignedHeaders=x-amz-date;host" + sig, ErrMalformedAuthorization},
		{"AWS4-HMAC-SHA256 Credential=AKID/20261129/us-east-1/s3/aws4_request, SignedHeaders=host;host" + sig, ErrMalformedAuthorization},
		{"AWS4-HMAC-SHA256 Credential=AKID/20261129/us-east-1/s3/aws4_request, SignedHeaders=Host" + sig, ErrMalformedAuthorization},
		{"AWS4-HMAC-SHA256 Credential=AKID/20261129/us-east-1/s3/aws4_request, SignedHeaders=authorization;host" + sig, ErrMalformedAuthorization},
		{"AWS4-HMAC-SHA256 Credential=AKID/20261129/us-east-1/s3/aws4_request, SignedHeaders=" + sig, ErrMalformedAuthorization},
		{"AWS4-HMAC-SHA256 Credential=/20261129/us-east-1/s3/aws4_request, SignedHeaders=host" + sig, ErrMalformedAuthorization},
		{"AWS4-HMAC-SHA256 " + strings.Repeat("x", maxAuthorization), ErrMalformedAuthorization},
	} {
		if _, err := parseAuthorization(tc.v); !errors.Is(err, tc.want) {
			t.Errorf("parseAuthorization(%.80q) = %v, want %v", tc.v, err, tc.want)
		}
	}
}

func TestBodyModes(t *testing.T) {
	hash := strings.Repeat("0a", 32)
	for _, tc := range []struct {
		name        string
		contentHash string // "" means absent
		eos         bool
		mode        BodyMode
		payload     string
	}{
		{"hash", hash, false, BodyStream, hash},
		{"hash, no body", hash, true, BodyStream, hash},
		{"unsigned payload", UnsignedPayload, false, BodyStream, UnsignedPayload},
		{"unsigned trailer", StreamingUnsignedPayloadTrailer, false, BodyStream, StreamingUnsignedPayloadTrailer},
		{"absent with body", "", false, BodyBuffer, ""},
		{"absent without body", "", true, BodyStream, EmptySHA256},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Request{Method: "PUT", Authority: "bucket.s3.us-west-2.amazonaws.com", Path: "/key"}
			names := []string{"host", "x-amz-date"}
			if tc.contentHash != "" {
				r.Headers = append(r.Headers, Header{"X-Amz-Content-Sha256", tc.contentHash})
				names = []string{"host", "x-amz-content-sha256", "x-amz-date"}
			}
			r.Headers = append(r.Headers, Header{"Authorization", guestAuth("us-west-2", "s3", names...)})
			in, err := Parse(r, Options{EndOfStream: tc.eos})
			if err != nil {
				t.Fatal(err)
			}
			if in.Body != tc.mode || in.PayloadHash != tc.payload {
				t.Fatalf("mode %v payload %q, want %v %q", in.Body, in.PayloadHash, tc.mode, tc.payload)
			}
			// The payload hash is the last line of the canonical request.
			body := []byte("some body")
			var s signed
			if in.Body == BodyStream {
				_, s, err = in.sign(testCreds, testNow, in.PayloadHash)
				if _, err := in.SignBody(testCreds, testNow, body); !errors.Is(err, ErrBodyMode) {
					t.Errorf("SignBody on a streaming request: %v", err)
				}
			} else {
				m, err := in.SignBody(testCreds, testNow, body)
				if err != nil {
					t.Fatal(err)
				}
				tc.payload = hexSHA256(body)
				_, s, _ = in.sign(testCreds, testNow, tc.payload)
				if m.Set[0].Value != authOf(t, in, tc.payload) {
					t.Error("SignBody did not sign the body's hash")
				}
				if _, err := in.Sign(testCreds, testNow); !errors.Is(err, ErrBodyMode) {
					t.Errorf("Sign on a buffered request: %v", err)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if last := s.canonicalRequest[strings.LastIndex(s.canonicalRequest, "\n")+1:]; last != tc.payload {
				t.Fatalf("canonical payload hash %q, want %q", last, tc.payload)
			}
		})
	}
}

func authOf(t *testing.T, in *Inbound, payload string) string {
	t.Helper()
	m, _, err := in.sign(testCreds, testNow, payload)
	if err != nil {
		t.Fatal(err)
	}
	return m.Set[0].Value
}

func TestRejections(t *testing.T) {
	s3put := func(hash string) Request {
		return Request{Method: "PUT", Authority: "bucket.s3.us-west-2.amazonaws.com", Path: "/key", Headers: []Header{
			{"x-amz-content-sha256", hash},
			{"authorization", guestAuth("us-west-2", "s3", "host", "x-amz-content-sha256", "x-amz-date")},
		}}
	}
	base := s3Get()
	for _, tc := range []struct {
		name string
		req  Request
		opts Options
		want error
	}{
		{"chunk-signed streaming", s3put("STREAMING-AWS4-HMAC-SHA256-PAYLOAD"), Options{}, ErrStreamingSigned},
		{"chunk-signed streaming with trailer", s3put("STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER"), Options{}, ErrStreamingSigned},
		{"chunk-signed event stream", s3put("STREAMING-AWS4-HMAC-SHA256-EVENTS"), Options{}, ErrStreamingSigned},
		{"SigV4A chunk-signed streaming", s3put("STREAMING-AWS4-ECDSA-P256-SHA256-PAYLOAD"), Options{}, ErrSigV4A},
		{"SigV4A", replaceHeader(base, "authorization",
			"AWS4-ECDSA-P256-SHA256 Credential=AKID/20261129/s3/aws4_request, SignedHeaders=host;x-amz-date;x-amz-region-set, Signature="+strings.Repeat("0", 64)),
			Options{}, ErrSigV4A},
		{"SigV2", replaceHeader(base, "authorization", "AWS AKID:abc"), Options{}, ErrAlgorithm},
		{"bad payload hash", s3put("deadbeef"), Options{}, ErrPayloadHash},
		{"uppercase payload hash", s3put(strings.Repeat("0A", 32)), Options{}, ErrPayloadHash},
		{"no authorization", Request{Method: "GET", Authority: "sts.amazonaws.com", Path: "/"}, Options{}, ErrNoAuthorization},
		{"two authorization headers", withHeader(base, "Authorization", guestAuth("us-west-2", "s3", "host")), Options{}, ErrHeader},
		{"two payload hashes", withHeader(base, "x-amz-content-sha256", UnsignedPayload), Options{}, ErrHeader},
		{"two hosts", withHeader(withHeader(base, "host", "a"), "host", "a"), Options{}, ErrHeader},
		{"host differs from authority", withHeader(base, "host", "other.s3.us-west-2.amazonaws.com"), Options{}, ErrHeader},
		{"no host", func() Request { r := s3Get(); r.Authority = ""; return r }(), Options{}, ErrHeader},
		{"signed header missing", replaceHeader(base, "authorization", guestAuth("us-west-2", "s3", "host", "range", "x-amz-content-sha256", "x-amz-date")), Options{}, ErrHeader},
		{"presigned query", func() Request { r := s3Get(); r.Path = "/key?X-Amz-Signature=abc"; return r }(), Options{}, ErrPresigned},
		{"presigned query, lowercase", func() Request { r := s3Get(); r.Path = "/key?x-amz-credential=abc"; return r }(), Options{}, ErrPresigned},
		{"bad escape in query", func() Request { r := s3Get(); r.Path = "/key?a=%zz"; return r }(), Options{}, ErrPath},
		{"bad escape in S3 path", func() Request { r := s3Get(); r.Path = "/key%2"; return r }(), Options{}, ErrPath},
		{"absolute-form target", func() Request { r := s3Get(); r.Path = "https://x/key"; return r }(), Options{}, ErrPath},
		{"fragment", func() Request { r := s3Get(); r.Path = "/key#x"; return r }(), Options{}, ErrPath},
		{"control character in target", func() Request { r := s3Get(); r.Path = "/key\r\nx: y"; return r }(), Options{}, ErrPath},
		{"region mismatch", replaceHeader(base, "authorization", guestAuth("eu-west-1", "s3", "host", "x-amz-content-sha256", "x-amz-date")), Options{}, ErrHostMismatch},
		{"service mismatch", replaceHeader(base, "authorization", guestAuth("us-west-2", "sts", "host", "x-amz-content-sha256", "x-amz-date")), Options{}, ErrHostMismatch},
		{"custom endpoint without scope", func() Request { r := s3Get(); r.Authority = "minio.example.com"; return r }(), Options{}, ErrHostMismatch},
		{"custom endpoint, wrong region", s3Get(), Options{Endpoint: &Endpoint{Region: "us-east-1", Service: "s3"}}, ErrHostMismatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(tc.req, tc.opts)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Parse = %v, want %v", err, tc.want)
			}
			if err.Error() == tc.want.Error() && !errors.Is(tc.want, ErrNoAuthorization) {
				t.Errorf("error %q has no detail", err)
			}
		})
	}
}

func TestCredentials(t *testing.T) {
	in, err := Parse(s3Get(), Options{EndOfStream: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []Credentials{
		{AccessKeyID: "", SecretAccessKey: "s"},
		{AccessKeyID: "AKID", SecretAccessKey: ""},
		{AccessKeyID: "AK/ID", SecretAccessKey: "s"},
		{AccessKeyID: "AKID", SecretAccessKey: "s", SessionToken: "tok\r\nx-evil: 1"},
		{AccessKeyID: "AKID", SecretAccessKey: "s", SessionToken: " tok"},
	} {
		if _, err := in.Sign(c, testNow); !errors.Is(err, ErrCredentials) {
			t.Errorf("Sign(%v) = %v, want ErrCredentials", c, err)
		}
	}
	for _, s := range []string{fmt.Sprint(testCreds), fmt.Sprintf("%+v", testCreds), fmt.Sprintf("%#v", testCreds), fmt.Sprintf("%s", testCreds)} { //nolint:staticcheck // S1025: every fmt verb is checked for a leak, %s included
		if strings.Contains(s, testCreds.SecretAccessKey) || strings.Contains(s, testCreds.SessionToken) {
			t.Errorf("formatted credentials leak a secret: %s", s)
		}
	}
}

// TestReplaceNeverMerge checks that the Guest's Authorization, X-Amz-Date
// and X-Amz-Security-Token are replaced: after the mutation each appears
// once, with the gateway's value, whatever case or count the Guest used.
func TestReplaceNeverMerge(t *testing.T) {
	for _, tc := range []struct {
		name       string
		guestToken []string
		realToken  string
	}{
		{"guest without token, role credentials", nil, "real-token"},
		{"guest without token, static keys", nil, ""},
		{"guest token, role credentials", []string{"guest-token"}, "real-token"},
		{"guest token, static keys", []string{"guest-token"}, ""},
		{"two guest tokens", []string{"guest-token", "guest-token-2"}, "real-token"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signed := []string{"host", "x-amz-content-sha256", "x-amz-date"}
			r := s3Get()
			r.Headers = []Header{
				{"X-Amz-Content-Sha256", EmptySHA256},
				{"X-Amz-Date", "20261129T110000Z"},
				{"x-amz-date", "20200101T000000Z"},
			}
			for _, tok := range tc.guestToken {
				r.Headers = append(r.Headers, Header{"X-Amz-Security-Token", tok})
			}
			if len(tc.guestToken) > 0 {
				signed = append(signed, "x-amz-security-token")
			}
			r.Headers = append(r.Headers, Header{"Authorization", guestAuth("us-west-2", "s3", signed...)})
			in, err := Parse(r, Options{EndOfStream: true})
			if err != nil {
				t.Fatal(err)
			}
			c := testCreds
			c.SessionToken = tc.realToken
			m, err := in.Sign(c, testNow)
			if err != nil {
				t.Fatal(err)
			}
			out := m.Apply(r.Headers)
			got := map[string][]string{}
			for _, h := range out {
				got[strings.ToLower(h.Name)] = append(got[strings.ToLower(h.Name)], h.Value)
			}
			if v := got["x-amz-date"]; !slices.Equal(v, []string{"20261129T120000Z"}) {
				t.Errorf("x-amz-date = %q", v)
			}
			if v := got["authorization"]; len(v) != 1 || !strings.HasPrefix(v[0], "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20261129/us-west-2/s3/aws4_request, ") {
				t.Errorf("authorization = %q", v)
			}
			wantSigned := "SignedHeaders=host;x-amz-content-sha256;x-amz-date,"
			if tc.realToken != "" {
				wantSigned = "SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token,"
				if v := got["x-amz-security-token"]; !slices.Equal(v, []string{tc.realToken}) {
					t.Errorf("x-amz-security-token = %q", v)
				}
			} else if v, ok := got["x-amz-security-token"]; ok {
				t.Errorf("x-amz-security-token kept: %q", v)
			}
			if !strings.Contains(got["authorization"][0], wantSigned) {
				t.Errorf("authorization %q does not have %s", got["authorization"][0], wantSigned)
			}
			for _, h := range out {
				if strings.Contains(h.Value, "guest-token") || strings.Contains(h.Value, "AKIDPLACEHOLDER") || strings.Contains(h.Value, "20261129T110000Z") {
					t.Errorf("Guest value survived: %s: %s", h.Name, h.Value)
				}
			}
		})
	}
}

// TestNeverSigned: hop-by-hop headers and Expect are dropped from the signed
// set even when the Guest signed them, and left in the request.
func TestNeverSigned(t *testing.T) {
	r := s3Get()
	r.Method = "PUT"
	r.Headers = []Header{
		{"expect", "100-continue"},
		{"transfer-encoding", "chunked"},
		{"x-amz-content-sha256", UnsignedPayload},
		{"authorization", guestAuth("us-west-2", "s3", "expect", "host", "transfer-encoding", "x-amz-content-sha256", "x-amz-date")},
	}
	in, err := Parse(r, Options{})
	if err != nil {
		t.Fatal(err)
	}
	m, err := in.Sign(testCreds, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(m.Set[0].Value, "SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token,") {
		t.Fatalf("authorization %s", m.Set[0].Value)
	}
	if len(m.Apply(r.Headers)) != 3+3 {
		t.Fatalf("mutation dropped other headers: %v", m.Apply(r.Headers))
	}
}
