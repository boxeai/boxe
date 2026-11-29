package sigv4

import (
	"slices"
	"strings"
	"testing"
)

// FuzzParseAuthorization: the parser never panics, and what it accepts is
// well formed and round-trips through its own output format.
func FuzzParseAuthorization(f *testing.F) {
	f.Add("AWS4-HMAC-SHA256 Credential=AKID/20261129/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=" + strings.Repeat("0", 64))
	f.Add("AWS4-HMAC-SHA256 Credential=AKID/20261129/us-east-1/s3/aws4_request,SignedHeaders=host,Signature=" + strings.Repeat("a", 64))
	f.Add("AWS4-ECDSA-P256-SHA256 Credential=AKID/20261129/s3/aws4_request, SignedHeaders=host, Signature=00")
	f.Add("AWS AKID:sig")
	f.Add("AWS4-HMAC-SHA256 Credential=//////, SignedHeaders=;;, Signature=")
	f.Fuzz(func(t *testing.T, v string) {
		a, err := ParseAuthorization(v)
		if err != nil {
			return
		}
		if a.Algorithm != AlgorithmHMAC || !isAccessKeyID(a.AccessKeyID) || !isScopeName(a.Scope.Region) ||
			!isScopeName(a.Scope.Service) || len(a.Scope.Date) != 8 || !isLowerHex(a.Signature, 64) {
			t.Fatalf("accepted a malformed header: %q -> %+v", v, a)
		}
		if !slices.IsSorted(a.SignedHeaders) || slices.Contains(a.SignedHeaders, "authorization") {
			t.Fatalf("bad signed headers %q", a.SignedHeaders)
		}
		again := a.Algorithm + " Credential=" + a.AccessKeyID + "/" + a.Scope.String() +
			", SignedHeaders=" + strings.Join(a.SignedHeaders, ";") + ", Signature=" + a.Signature
		b, err := ParseAuthorization(again)
		if err != nil || !slices.Equal(a.SignedHeaders, b.SignedHeaders) || a.Scope != b.Scope || a.AccessKeyID != b.AccessKeyID {
			t.Fatalf("re-parse of %q: %v", again, err)
		}
	})
}

// FuzzParse drives the whole request path: target, host, payload hash and
// one extra header are fuzzed under a valid Authorization. Parse never
// panics; when it accepts, Sign succeeds and its Authorization parses back
// to the same scope, and the mutation leaves exactly one of each signing
// header.
func FuzzParse(f *testing.F) {
	f.Add("GET", "bucket.s3.us-west-2.amazonaws.com", "/key?a=1&a=2&b", EmptySHA256, "range", "bytes=0-1", "s3", true)
	f.Add("PUT", "s3.us-west-2.amazonaws.com", "/b/k%20x", UnsignedPayload, "content-type", "text/plain", "s3", false)
	f.Add("POST", "sts.us-west-2.amazonaws.com", "/", "", "content-type", "application/x-www-form-urlencoded", "sts", false)
	f.Add("GET", "lambda.us-west-2.amazonaws.com", "/a/./b/../c//?x=%2F", "", "x-amz-target", "a", "lambda", true)
	f.Add("PUT", "bucket.s3.us-west-2.amazonaws.com", "/k", StreamingUnsignedPayloadTrailer, "x-amz-trailer", "x-amz-checksum-crc32", "s3", false)
	f.Add("PUT", "bucket.s3.us-west-2.amazonaws.com", "/k", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD", "x", "y", "s3", false)
	f.Fuzz(func(t *testing.T, method, host, path, payload, hname, hvalue, service string, eos bool) {
		hname = strings.ToLower(hname)
		signed := []string{"host", "x-amz-date"}
		req := Request{Method: method, Authority: host, Path: path}
		if payload != "" {
			req.Headers = append(req.Headers, Header{"x-amz-content-sha256", payload})
			signed = append(signed, "x-amz-content-sha256")
		}
		if isLowerToken(hname) && !slices.Contains(signed, hname) && hname != "authorization" {
			req.Headers = append(req.Headers, Header{hname, hvalue})
			signed = append(signed, hname)
		}
		slices.Sort(signed)
		if !isScopeName(service) {
			service = "s3"
		}
		req.Headers = append(req.Headers, Header{"authorization", guestAuth("us-west-2", service, signed...)})
		for _, opts := range []Options{{EndOfStream: eos}, {EndOfStream: eos, Endpoint: &Endpoint{Region: "us-west-2", Service: service}}} {
			in, err := Parse(req, opts)
			if err != nil {
				continue
			}
			var m Mutation
			if in.Body == BodyBuffer {
				m, err = in.SignBody(testCreds, testNow, []byte(hvalue))
			} else {
				m, err = in.Sign(testCreds, testNow)
			}
			if err != nil {
				t.Fatalf("Parse accepted but signing failed: %v", err)
			}
			a, err := ParseAuthorization(m.Set[0].Value)
			if err != nil || a.Scope.Region != "us-west-2" || a.Scope.Service != service || a.AccessKeyID != testCreds.AccessKeyID {
				t.Fatalf("own Authorization %q: %v", m.Set[0].Value, err)
			}
			count := map[string]int{}
			for _, h := range m.Apply(req.Headers) {
				count[strings.ToLower(h.Name)]++
			}
			if count["authorization"] != 1 || count["x-amz-date"] != 1 || count["x-amz-security-token"] != 1 {
				t.Fatalf("mutation left %v", count)
			}
		}
	})
}

// FuzzCanonical: the canonicalisers never panic, and their output uses only
// the SigV4 alphabet.
func FuzzCanonical(f *testing.F) {
	f.Add("/a/b%20c/../d?x=1&x=%zz")
	f.Add("//./ሴ?ሴ=ሴ&+=+")
	f.Fuzz(func(t *testing.T, target string) {
		path, query, _ := strings.Cut(target, "?")
		for _, norm := range []bool{true, false} {
			if u, err := canonicalURI(path, norm); err == nil && !canonicalAlphabet(u, "/%") {
				t.Fatalf("canonicalURI(%q, %v) = %q", path, norm, u)
			}
		}
		if q, err := canonicalQuery(query); err == nil && !canonicalAlphabet(q, "%=&") {
			t.Fatalf("canonicalQuery(%q) = %q", query, q)
		} else if err == nil && strings.ContainsRune(query, '+') {
			t.Fatalf("canonicalQuery accepted a raw '+' in %q (D9)", query)
		}
	})
}

func canonicalAlphabet(s, extra string) bool {
	for i := 0; i < len(s); i++ {
		if !isUnreserved(s[i]) && strings.IndexByte(extra, s[i]) < 0 {
			return false
		}
	}
	return true
}
