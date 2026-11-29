package credprovider

import (
	"bytes"
	"errors"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	credproviderv1 "github.com/samueltorres/boxe/api/proto/boxe/credprovider/v1"
)

func TestSandboxNamespace(t *testing.T) {
	for raw, want := range map[string]string{
		"spiffe://boxe.local/ns/research/sandbox/alice":       "research",
		"spiffe://boxe.local/ns/research/direct/coding-dcxp8": "research",
	} {
		if got, err := SandboxNamespace("boxe.local", raw); err != nil || got != want {
			t.Errorf("SandboxNamespace(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
	for _, raw := range []string{
		"",
		"spiffe://other.domain/ns/research/sandbox/alice",             // other trust domain
		"spiffe://boxe.local/ns/boxe-system/sa/boxe-egress",           // a component, not a Sandbox
		"spiffe://boxe.local/ns/research/sandbox",                     // no name
		"spiffe://boxe.local/ns/research/sandbox/alice/extra",         // too long
		"spiffe://boxe.local/team/research/sandbox/alice",             // not /ns/
		"spiffe://boxe.local/ns/Research/sandbox/alice",               // not a DNS-1123 label
		"spiffe://boxe.local/ns/research/sandbox/Alice_",              // not a DNS-1123 subdomain
		"spiffe://boxe.local/ns/research/sandbox/alice?x=1",           // query
		"https://boxe.local/ns/research/sandbox/alice",                // not SPIFFE
		"spiffe://boxe.local/ns/../sandbox/alice",                     // dot segment
		"spiffe://boxe.local/ns/research/sandboxes/alice",             // unknown kind
		"spiffe://boxe.local//ns/research/sandbox/alice",              // empty segment
		"spiffe://boxe.local/ns/research/sandbox/alice/",              // trailing slash
		"spiffe://boxe.local:8443/ns/research/sandbox/alice",          // port
		"spiffe://user@boxe.local/ns/research/sandbox/alice",          // userinfo
		"spiffe://boxe.local/ns/research/direct/" + string([]byte{0}), // control
	} {
		if got, err := SandboxNamespace("boxe.local", raw); err == nil {
			t.Errorf("SandboxNamespace(%q) = %q, want error", raw, got)
		}
	}
}

func TestCheckValue(t *testing.T) {
	ok := [][]byte{
		[]byte("sk-ant-api03-abc"),
		[]byte("a b"),
		[]byte("~!@#$%^&*()_+{}|:\"<>?`-=[]\\;',./"),
		bytes.Repeat([]byte("x"), MaxValueBytes),
	}
	for _, v := range ok {
		if r := CheckValue(v); r != nil {
			t.Errorf("CheckValue(%q) = %v", v, r)
		}
	}
	for name, c := range map[string]struct {
		v    []byte
		want credproviderv1.FailureReason
	}{
		"empty":            {nil, credproviderv1.FailureReason_VALUE_EMPTY},
		"zero length":      {[]byte{}, credproviderv1.FailureReason_VALUE_EMPTY},
		"too large":        {bytes.Repeat([]byte("x"), MaxValueBytes+1), credproviderv1.FailureReason_VALUE_TOO_LARGE},
		"trailing newline": {[]byte("token\n"), credproviderv1.FailureReason_VALUE_INVALID},
		"CRLF injection":   {[]byte("token\r\nx-evil: 1"), credproviderv1.FailureReason_VALUE_INVALID},
		"tab":              {[]byte("to\tken"), credproviderv1.FailureReason_VALUE_INVALID},
		"NUL":              {[]byte("to\x00ken"), credproviderv1.FailureReason_VALUE_INVALID},
		"DEL":              {[]byte("token\x7f"), credproviderv1.FailureReason_VALUE_INVALID},
		"high byte":        {[]byte("tok\x80en"), credproviderv1.FailureReason_VALUE_INVALID},
		"UTF-8":            {[]byte("tökén"), credproviderv1.FailureReason_VALUE_INVALID},
		"leading space":    {[]byte(" token"), credproviderv1.FailureReason_VALUE_INVALID},
		"trailing space":   {[]byte("token "), credproviderv1.FailureReason_VALUE_INVALID},
	} {
		r := CheckValue(c.v)
		if r == nil || r.Reason != c.want {
			t.Errorf("%s: CheckValue = %v, want %v", name, r, c.want)
			continue
		}
		// The message never quotes the value.
		if len(c.v) > 0 && bytes.Contains([]byte(r.Msg), bytes.TrimSpace(c.v)) {
			t.Errorf("%s: message %q quotes the value", name, r.Msg)
		}
	}
}

// Every reason has a code, and every (code, reason) pair is distinct, which
// is trivially true once every reason has exactly one code; the check here is
// that none is missing.
func TestEveryReasonHasACode(t *testing.T) {
	for v, name := range credproviderv1.FailureReason_name {
		r := credproviderv1.FailureReason(v)
		if r == credproviderv1.FailureReason_FAILURE_REASON_UNSPECIFIED {
			continue
		}
		if _, ok := reasonCode[r]; !ok {
			t.Errorf("reason %s has no code", name)
		}
	}
}

func TestHTTPStatus(t *testing.T) {
	want := map[credproviderv1.FailureReason]int{
		credproviderv1.FailureReason_CALLER_NOT_EGRESS_GATEWAY: 503,
		credproviderv1.FailureReason_REQUEST_INVALID:           403,
		credproviderv1.FailureReason_SANDBOX_ID_INVALID:        403,
		credproviderv1.FailureReason_REFERENCE_UNSUPPORTED:     403,
		credproviderv1.FailureReason_NAMESPACE_MISMATCH:        403,
		credproviderv1.FailureReason_SECRET_NOT_ENABLED:        403,
		credproviderv1.FailureReason_SECRET_NOT_FOUND:          403,
		credproviderv1.FailureReason_KEY_NOT_FOUND:             403,
		credproviderv1.FailureReason_VALUE_EMPTY:               403,
		credproviderv1.FailureReason_VALUE_INVALID:             403,
		credproviderv1.FailureReason_VALUE_TOO_LARGE:           403,
		credproviderv1.FailureReason_DEPENDENCY_UNAVAILABLE:    503,
		credproviderv1.FailureReason_DEPENDENCY_TIMEOUT:        503,
		credproviderv1.FailureReason_SANDBOX_MISMATCH:          403,
		credproviderv1.FailureReason_SANDBOX_NOT_ELIGIBLE:      403,
		credproviderv1.FailureReason_SESSION_NAME_INVALID:      403,
		credproviderv1.FailureReason_ROLE_DENIED:               403,
	}
	if len(want) != len(reasonCode) {
		t.Fatalf("table covers %d reasons, contract has %d", len(want), len(reasonCode))
	}
	for reason, code := range want {
		err := Refuse(reason, "x").Status(nil)
		if got := HTTPStatus(err); got != code {
			t.Errorf("%s: HTTPStatus = %d, want %d", reason, got, code)
		}
		if got := Reason(err); got != reason {
			t.Errorf("Reason = %s, want %s", got, reason)
		}
	}
	// Anything else, including transport failures and unknown codes, is 503.
	for _, err := range []error{
		status.Error(codes.Unavailable, "connection refused"),
		status.Error(codes.DeadlineExceeded, "deadline"),
		status.Error(codes.Unknown, "?"),
		status.Error(codes.Internal, "?"),
		status.Error(codes.ResourceExhausted, "?"),
		errors.New("not a status"),
	} {
		if got := HTTPStatus(err); got != 503 {
			t.Errorf("HTTPStatus(%v) = %d, want 503", err, got)
		}
		if Reason(err) != credproviderv1.FailureReason_FAILURE_REASON_UNSPECIFIED {
			t.Errorf("Reason(%v) not unspecified", err)
		}
	}
}

func TestCheckReference(t *testing.T) {
	good := &credproviderv1.SecretKeyReference{Namespace: "research", Name: "anthropic", Key: "api-key"}
	if r := CheckReference(good); r != nil {
		t.Fatal(r)
	}
	for _, ref := range []*credproviderv1.SecretKeyReference{
		nil,
		{Name: "anthropic", Key: "api-key"},
		{Namespace: "research", Key: "api-key"},
		{Namespace: "research", Name: "anthropic"},
		{Namespace: "Research", Name: "anthropic", Key: "api-key"},
		{Namespace: "research", Name: "../x", Key: "api-key"},
		{Namespace: "research", Name: "anthropic", Key: "a/b"},
		{Namespace: "research", Name: "anthropic", Key: ".."},
	} {
		if r := CheckReference(ref); r == nil || r.Reason != credproviderv1.FailureReason_REQUEST_INVALID {
			t.Errorf("CheckReference(%v) = %v", ref, r)
		}
	}
}
