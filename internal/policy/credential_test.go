package policy

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/credentialuri"
)

// k8sURI is the k8s.boxe.dev URI of a key of a Secret in the test
// namespace.
func k8sURI(secret, key string) string { return credentialuri.K8s(ns, secret, key) }

// withCred sets a replaceHeaders effect with one credentialUri entry, a key
// of a Secret in the test namespace, on an http or https rule; on http it
// also opts in to cleartext.
func withCred(rule v1alpha1.EgressRule, header, prefix, secret, key string) v1alpha1.EgressRule {
	return withHeaders(rule, v1alpha1.ReplaceHeader{Header: header, Prefix: prefix, CredentialURI: k8sURI(secret, key)})
}

// withHeaders sets a replaceHeaders effect with the entries given.
func withHeaders(rule v1alpha1.EgressRule, hs ...v1alpha1.ReplaceHeader) v1alpha1.EgressRule {
	return withEffects(rule, &v1alpha1.Effects{ReplaceHeaders: hs})
}

// withEffects sets effects on an http or https rule; on http it also opts
// in to cleartext.
func withEffects(rule v1alpha1.EgressRule, e *v1alpha1.Effects) v1alpha1.EgressRule {
	switch {
	case rule.HTTP != nil:
		rule.HTTP.Effects, rule.HTTP.AllowCleartextCredential = e, true
	case rule.HTTPS != nil:
		rule.HTTPS.Effects = e
	default:
		panic("effects on a rule that has none")
	}
	return rule
}

// jwt is a sandboxJwt entry.
func jwt(header, aud string, seconds int64) v1alpha1.ReplaceHeader {
	return v1alpha1.ReplaceHeader{Header: header, Prefix: "Bearer ", SandboxJWT: &v1alpha1.SandboxJWT{Audiences: []string{aud}, ExpirationSeconds: seconds}}
}

func credOf(t *testing.T, p *Policy, r Request) *Credential {
	t.Helper()
	d := p.DecideRequest(r)
	if d.Verdict != Inspect {
		t.Fatalf("DecideRequest(%+v) = %v/%s, want an allow", r, d.Verdict, d.Reason)
	}
	return d.Credential
}

func TestCredentialOnAllowedRequests(t *testing.T) {
	p := Compile([]*v1alpha1.EgressPolicy{
		pol("a",
			withCred(withRoutes(httpsRule("api.example.com"), rt("POST", "/v1/messages")), "X-Api-Key", "", "anthropic", "api-key"),
			withCred(httpsRule("*.example.com"), "authorization", "Bearer ", "wild", "token"),
			httpsRule("plain.example.com"),
			withCred(httpRule("cleartext.example.com"), "x-api-key", "", "clear", "k"),
		),
		pol("b", withCred(withRoutes(httpsRule("api.example.com"), rt("GET", "/v1/models")), "x-api-key", "", "anthropic", "api-key")),
	})
	mustAccept(t, p)

	want := &Credential{Headers: []HeaderEffect{{Header: "x-api-key", URI: k8sURI("anthropic", "api-key")}}}
	if got := credOf(t, p, req(tls("api.example.com", 443), "POST", "/v1/messages")); !Same(got, want) {
		t.Errorf("api.example.com POST: credential %v, want %v (header name lower-cased)", got, want)
	}
	// The union of routes: the second policy's rule carries the same effect.
	if got := credOf(t, p, req(tls("api.example.com", 443), "GET", "/v1/models")); !Same(got, want) {
		t.Errorf("api.example.com GET (policy b): credential %v, want %v", got, want)
	}
	// A route denial has no credential.
	if d := p.DecideRequest(req(tls("api.example.com", 443), "GET", "/v1/messages")); d.Verdict != Deny || d.Credential != nil {
		t.Errorf("route denial: %v/%s credential %v", d.Verdict, d.Reason, d.Credential)
	}
	// The most specific pattern decides: the wildcard's credential is not
	// applied to api.example.com, and is to another name under it.
	if got := credOf(t, p, req(tls("other.example.com", 443), "GET", "/")); got == nil || got.Headers[0].URI != k8sURI("wild", "token") || got.Headers[0].Prefix != "Bearer " {
		t.Errorf("other.example.com: credential %v", got)
	}
	// A rule without a credential gives none, even under a wildcard that
	// has one.
	if got := credOf(t, p, req(tls("plain.example.com", 443), "GET", "/")); got != nil {
		t.Errorf("plain.example.com: credential %v, want none", got)
	}
	// Cleartext, opted in.
	if got := credOf(t, p, req(plain("cleartext.example.com", 80), "GET", "/")); got == nil || got.Headers[0].URI != k8sURI("clear", "k") {
		t.Errorf("cleartext: credential %v", got)
	}
	// The same host on the other leg, or on another port, has no rule.
	if d := p.DecideRequest(req(plain("api.example.com", 80), "POST", "/v1/messages")); d.Verdict != Deny || d.Credential != nil {
		t.Errorf("cleartext to an https-only host: %v/%s credential %v", d.Verdict, d.Reason, d.Credential)
	}
	// Decide (the host verdict) never carries a credential.
	if d := p.Decide(tls("api.example.com", 443)); d.Credential != nil {
		t.Errorf("Decide carries a credential")
	}
}

// D43: a would-deny decision of an Audit policy carries no credential.
func TestCredentialAuditWouldDeny(t *testing.T) {
	p := pol("audit", withCred(withRoutes(httpsRule("api.example.com"), rt("POST", "/v1/messages")), "x-api-key", "", "s", "k"))
	p.Spec.EnforcementMode = v1alpha1.EnforcementModeAudit
	c := Compile([]*v1alpha1.EgressPolicy{p})
	mustAccept(t, c)
	for _, path := range []string{"/v1/other", "/v1/%2e%2e/x"} {
		d := c.DecideRequest(req(tls("api.example.com", 443), "POST", path))
		if !d.WouldDeny || d.Credential != nil {
			t.Errorf("%s: would-deny %v credential %v", path, d.WouldDeny, d.Credential)
		}
	}
	if d := c.DecideRequest(req(tls("api.example.com", 443), "POST", "/v1/messages")); d.WouldDeny || d.Credential == nil {
		t.Errorf("matched route in Audit: would-deny %v credential %v", d.WouldDeny, d.Credential)
	}
}

func TestCredentialPassthroughNeverCarries(t *testing.T) {
	p := Compile([]*v1alpha1.EgressPolicy{pol("a",
		withCred(httpsRule("api.example.com"), "x-api-key", "", "s", "k"),
		passRule("api.example.com", 8443),
	)})
	mustAccept(t, p)
	if d := p.Decide(tls("api.example.com", 8443)); d.Verdict != Passthrough || d.Credential != nil {
		t.Fatalf("passthrough port: %v credential %v", d.Verdict, d.Credential)
	}
	if d := p.DecideRequest(req(tls("api.example.com", 8443), "GET", "/")); d.Verdict != Deny || d.Credential != nil {
		t.Fatalf("a request on a passthrough port: %v/%s credential %v", d.Verdict, d.Reason, d.Credential)
	}
}

// D19, D20: with routes omitted on one rule, a request that rule allows
// gets that rule's credential, never another rule's.
func TestCredentialRoutesOmittedRule(t *testing.T) {
	p := Compile([]*v1alpha1.EgressPolicy{
		pol("a", withCred(withRoutes(httpsRule("h.example.com"), rt("GET", "/a")), "x-api-key", "", "s", "k")),
		pol("b", withCred(httpsRule("h.example.com"), "x-api-key", "", "s", "k")),
	})
	mustAccept(t, p)
	for _, path := range []string{"/a", "/b", "/%2e%2e/x"} {
		if got := credOf(t, p, req(tls("h.example.com", 443), "GET", path)); got == nil || got.Headers[0].URI != k8sURI("s", "k") {
			t.Errorf("%s: credential %v", path, got)
		}
	}
}

// D59: TRACE and CONNECT never pass a credential slot, even through a rule
// whose routes are omitted (which allows any other method, D17); a rule
// without a credential still passes them; in Audit they are would-deny,
// forwarded without the credential (D43).
func TestCredentialSlotRefusesTraceAndConnect(t *testing.T) {
	p := Compile([]*v1alpha1.EgressPolicy{pol("a",
		withCred(httpsRule("cred.example.com"), "x-api-key", "", "s", "k"),
		withCred(httpRule("cred.example.com"), "x-api-key", "", "s", "k"),
		httpsRule("open.example.com"),
	)})
	mustAccept(t, p)
	for _, in := range []Input{tls("cred.example.com", 443), plain("cred.example.com", 80)} {
		for _, m := range []string{"TRACE", "CONNECT", "trace", "Connect"} {
			d := p.DecideRequest(req(in, m, "/"))
			if d.Verdict != Deny || d.Reason != ReasonNoMatchingRoute || d.Credential != nil || d.Rule == nil {
				t.Errorf("%s %+v: %v/%s rule %v credential %v, want a route denial without a credential", m, in, d.Verdict, d.Reason, d.Rule, d.Credential)
			}
		}
		for _, m := range []string{"GET", "PROPFIND", "TRACK"} {
			if got := credOf(t, p, req(in, m, "/")); got == nil {
				t.Errorf("%s %+v: no credential", m, in)
			}
		}
	}
	for _, m := range []string{"TRACE", "CONNECT"} {
		if d := p.DecideRequest(req(tls("open.example.com", 443), m, "/")); d.Verdict != Inspect || d.Credential != nil {
			t.Errorf("%s to a host without a credential: %v/%s", m, d.Verdict, d.Reason)
		}
	}
	a := pol("audit", withCred(httpsRule("cred.example.com"), "x-api-key", "", "s", "k"))
	a.Spec.EnforcementMode = v1alpha1.EnforcementModeAudit
	c := Compile([]*v1alpha1.EgressPolicy{a})
	mustAccept(t, c)
	if d := c.DecideRequest(req(tls("cred.example.com", 443), "TRACE", "/")); !d.WouldDeny || d.Credential != nil || d.Reason != ReasonNoMatchingRoute {
		t.Errorf("Audit TRACE: would-deny %v reason %s credential %v", d.WouldDeny, d.Reason, d.Credential)
	}
}

func TestCredentialConflicts(t *testing.T) {
	cases := []struct {
		name     string
		policies []*v1alpha1.EgressPolicy
		// rejected lists the rejected policies; empty means all accepted.
		rejected []string
		message  string
	}{
		{
			name: "different secrets across policies",
			policies: []*v1alpha1.EgressPolicy{
				pol("a", withCred(httpsRule("api.example.com"), "x-api-key", "", "one", "k")),
				pol("b", withCred(httpsRule("api.example.com"), "x-api-key", "", "two", "k")),
			},
			rejected: []string{"a", "b"},
			message:  "api.example.com:443 is named with different credentials: credential replaceHeaders x-api-key from boxe-secret://k8s.boxe.dev/research/one/k on https rule research/a rules[0], credential replaceHeaders x-api-key from boxe-secret://k8s.boxe.dev/research/two/k on https rule research/b rules[0]; give every rule naming it the same credential",
		},
		{
			name: "different keys in one policy",
			policies: []*v1alpha1.EgressPolicy{pol("a",
				withCred(httpsRule("api.example.com"), "x-api-key", "", "s", "one"),
				withCred(httpsRule("api.example.com"), "x-api-key", "", "s", "two"),
			)},
			rejected: []string{"a"},
		},
		{
			name: "different header",
			policies: []*v1alpha1.EgressPolicy{
				pol("a", withCred(httpsRule("api.example.com"), "x-api-key", "", "s", "k")),
				pol("b", withCred(httpsRule("api.example.com"), "authorization", "", "s", "k")),
			},
			rejected: []string{"a", "b"},
		},
		{
			name: "different prefix",
			policies: []*v1alpha1.EgressPolicy{
				pol("a", withCred(httpsRule("api.example.com"), "authorization", "Bearer ", "s", "k")),
				pol("b", withCred(httpsRule("api.example.com"), "authorization", "token ", "s", "k")),
			},
			rejected: []string{"a", "b"},
		},
		{
			name: "credential and none (D50)",
			policies: []*v1alpha1.EgressPolicy{
				pol("a", withCred(httpsRule("api.example.com"), "x-api-key", "", "s", "k")),
				pol("b", withRoutes(httpsRule("api.example.com"), rt("GET", "-"))),
			},
			rejected: []string{"a", "b"},
			message: "api.example.com:443 is named with different credentials: credential replaceHeaders x-api-key from boxe-secret://k8s.boxe.dev/research/s/k on https rule research/a rules[0], none on https rule research/b rules[0]; " +
				"give every rule naming it the same credential, for example by putting the credential on the team-wide rule too, or by excluding those Sandboxes from the team-wide policy's sandboxSelector with a NotIn expression",
		},
		{
			name: "cleartext leg",
			policies: []*v1alpha1.EgressPolicy{
				pol("a", withCred(httpRule("plain.example.com"), "x-api-key", "", "one", "k")),
				pol("b", withCred(httpRule("plain.example.com"), "x-api-key", "", "two", "k")),
			},
			rejected: []string{"a", "b"},
		},
		{
			name: "header names differ only in case: same effect",
			policies: []*v1alpha1.EgressPolicy{
				pol("a", withCred(httpsRule("api.example.com"), "X-Api-Key", "", "s", "k")),
				pol("b", withCred(withRoutes(httpsRule("api.example.com"), rt("GET", "/x")), "x-api-key", "", "s", "k")),
			},
		},
		{
			name: "one header versus two",
			policies: []*v1alpha1.EgressPolicy{
				pol("a", withCred(httpsRule("api.example.com"), "x-api-key", "", "s", "k")),
				pol("b", withHeaders(httpsRule("api.example.com"), v1alpha1.ReplaceHeader{Header: "x-api-key", CredentialURI: k8sURI("s", "k")}, jwt("x-caller", "https://api.example.com", 900))),
			},
			rejected: []string{"a", "b"},
		},
		{
			name: "two sandboxJwt lifetimes",
			policies: []*v1alpha1.EgressPolicy{
				pol("a", withHeaders(httpsRule("api.example.com"), jwt("authorization", "https://api.example.com", 900))),
				pol("b", withHeaders(httpsRule("api.example.com"), jwt("authorization", "https://api.example.com", 600))),
			},
			rejected: []string{"a", "b"},
		},
		{
			name: "two sandboxJwt audiences",
			policies: []*v1alpha1.EgressPolicy{
				pol("a", withHeaders(httpsRule("api.example.com"), jwt("authorization", "https://api.example.com", 900))),
				pol("b", withHeaders(httpsRule("api.example.com"), jwt("authorization", "https://other.example.com", 900))),
			},
			rejected: []string{"a", "b"},
		},
		{
			name: "a provider URI versus a sandboxJwt on one header",
			policies: []*v1alpha1.EgressPolicy{
				pol("a", withCred(httpsRule("api.example.com"), "authorization", "Bearer ", "s", "k")),
				pol("b", withHeaders(httpsRule("api.example.com"), jwt("authorization", "https://api.example.com", 900))),
			},
			rejected: []string{"a", "b"},
		},
		{
			name: "the same headers in another order: same effects",
			policies: []*v1alpha1.EgressPolicy{
				pol("a", withHeaders(httpsRule("api.example.com"), v1alpha1.ReplaceHeader{Header: "x-api-key", CredentialURI: k8sURI("s", "k")}, jwt("x-caller", "https://api.example.com", 900))),
				pol("b", withHeaders(withRoutes(httpsRule("api.example.com"), rt("GET", "/x")), jwt("X-Caller", "https://api.example.com", 900), v1alpha1.ReplaceHeader{Header: "X-Api-Key", CredentialURI: k8sURI("s", "k")})),
			},
		},
		{
			name: "other port: no conflict",
			policies: []*v1alpha1.EgressPolicy{
				pol("a", withCred(httpsRule("api.example.com"), "x-api-key", "", "one", "k")),
				pol("b", withCred(httpsRule("api.example.com", 8443), "x-api-key", "", "two", "k")),
			},
		},
		{
			name: "other leg: no conflict",
			policies: []*v1alpha1.EgressPolicy{
				pol("a", withCred(httpsRule("api.example.com", 8080), "x-api-key", "", "one", "k")),
				pol("b", withCred(httpRule("api.example.com", 8080), "x-api-key", "", "two", "k")),
			},
		},
		{
			name: "less specific pattern: no conflict",
			policies: []*v1alpha1.EgressPolicy{
				pol("a", withCred(httpsRule("api.example.com"), "x-api-key", "", "one", "k")),
				pol("b", withCred(httpsRule("*.example.com"), "x-api-key", "", "two", "k")),
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := Compile(tc.policies)
			var got []string
			for _, r := range p.Rejections() {
				got = append(got, r.Policy.Name)
				if r.Reason != v1alpha1.ReasonConflict {
					t.Errorf("%s rejected as %s: %s", r.Policy, r.Reason, r.Message)
				}
				if tc.message != "" && !strings.Contains(r.Message, tc.message) {
					t.Errorf("%s message %q, want it to contain %q", r.Policy, r.Message, tc.message)
				}
			}
			if strings.Join(got, ",") != strings.Join(tc.rejected, ",") {
				t.Fatalf("rejected %v, want %v", got, tc.rejected)
			}
			if len(tc.rejected) > 0 {
				// The host is denied, and no credential is handed out.
				for _, in := range []Input{tls("api.example.com", 443), plain("plain.example.com", 80)} {
					d := p.DecideRequest(req(in, "GET", "/x"))
					if d.Credential != nil || (d.Verdict != Deny) {
						t.Errorf("%v after a conflict: %v/%s credential %v", in, d.Verdict, d.Reason, d.Credential)
					}
				}
			}
		})
	}
}

func TestInvalidCredentialsReject(t *testing.T) {
	bad := func(mut func(*v1alpha1.ReplaceHeader)) v1alpha1.EgressRule {
		r := withCred(httpsRule("api.example.com"), "x-api-key", "", "s", "k")
		mut(&r.HTTPS.Effects.ReplaceHeaders[0])
		return r
	}
	nine := make([]v1alpha1.ReplaceHeader, 9)
	for i := range nine {
		nine[i] = v1alpha1.ReplaceHeader{Header: fmt.Sprintf("x-h%d", i), CredentialURI: k8sURI("s", "k")}
	}
	cases := []struct {
		name string
		rule v1alpha1.EgressRule
		msg  string
	}{
		{"http without opt-in", func() v1alpha1.EgressRule {
			r := withCred(httpRule("a.example.com"), "x-api-key", "", "s", "k")
			r.HTTP.AllowCleartextCredential = false
			return r
		}(), "allowCleartextCredential"},
		{"no kind", func() v1alpha1.EgressRule {
			r := httpsRule("a.example.com")
			r.HTTPS.Effects = &v1alpha1.Effects{}
			return r
		}(), "exactly one of replaceHeaders"},
		{"replaceHeaders empty", withEffects(httpsRule("api.example.com"), &v1alpha1.Effects{ReplaceHeaders: []v1alpha1.ReplaceHeader{}}), "1 to 8 entries"},
		{"nine headers", withHeaders(httpsRule("api.example.com"), nine...), "1 to 8 entries"},
		{"the same header twice", withHeaders(httpsRule("api.example.com"),
			v1alpha1.ReplaceHeader{Header: "X-Api-Key", CredentialURI: k8sURI("s", "k")}, jwt("x-api-key", "aud", 300)), "replaced by another entry too"},
		{"neither URI nor JWT", bad(func(h *v1alpha1.ReplaceHeader) { h.CredentialURI = "" }), "exactly one of credentialUri, sandboxJwt"},
		{"both URI and JWT", bad(func(h *v1alpha1.ReplaceHeader) { h.SandboxJWT = jwt("x", "aud", 300).SandboxJWT }), "exactly one of credentialUri, sandboxJwt"},
		{"bad URI", bad(func(h *v1alpha1.ReplaceHeader) { h.CredentialURI = "boxe-secret://k8s.boxe.dev/a/b/" }), "credentialUri"},
		{"URI of another scheme", bad(func(h *v1alpha1.ReplaceHeader) { h.CredentialURI = "ate-secret://k8s.io/default/a/b/c" }), "credentialUri"},
		{"URI with a query", bad(func(h *v1alpha1.ReplaceHeader) { h.CredentialURI = "boxe-secret://k8s.boxe.dev/a/b/c?x" }), "credentialUri"},
		{"sandboxJwt two audiences", withHeaders(httpsRule("api.example.com"), v1alpha1.ReplaceHeader{Header: "x", SandboxJWT: &v1alpha1.SandboxJWT{Audiences: []string{"a", "b"}, ExpirationSeconds: 300}}), "exactly one audience"},
		{"sandboxJwt no audience", withHeaders(httpsRule("api.example.com"), v1alpha1.ReplaceHeader{Header: "x", SandboxJWT: &v1alpha1.SandboxJWT{ExpirationSeconds: 300}}), "exactly one audience"},
		{"sandboxJwt audience with a space", withHeaders(httpsRule("api.example.com"), jwt("x", "a b", 300)), "printable ASCII"},
		{"sandboxJwt ingress audience", withHeaders(httpsRule("api.example.com"), jwt("x", DefaultIngressAudience, 300)), "reserved for the sandboxToken effect"},
		{"sandboxJwt ingress audience, other case", withHeaders(httpsRule("api.example.com"), jwt("x", "Boxe-Ingress", 300)), "reserved for the sandboxToken effect"},
		{"sandboxJwt STS audience", withHeaders(httpsRule("api.example.com"), jwt("x", "sts.amazonaws.com", 300)), "reserved for the aws provider"},
		{"sandboxJwt lifetime 299", withHeaders(httpsRule("api.example.com"), jwt("x", "aud", 299)), "300 to 3600"},
		{"sandboxJwt lifetime 3601", withHeaders(httpsRule("api.example.com"), jwt("x", "aud", 3601)), "300 to 3600"},
		{"sandboxJwt no lifetime", withHeaders(httpsRule("api.example.com"), jwt("x", "aud", 0)), "300 to 3600"},
		{"sandboxJwt on http without opt-in", func() v1alpha1.EgressRule {
			r := withHeaders(httpRule("a.example.com"), jwt("x", "aud", 300))
			r.HTTP.AllowCleartextCredential = false
			return r
		}(), "allowCleartextCredential"},
		{"empty header name", bad(func(h *v1alpha1.ReplaceHeader) { h.Header = "" }), "replaceHeaders[0].header"},
		{"header name with space", bad(func(h *v1alpha1.ReplaceHeader) { h.Header = "x key" }), "replaceHeaders[0].header"},
		{"pseudo-header", bad(func(h *v1alpha1.ReplaceHeader) { h.Header = ":authority" }), "replaceHeaders[0].header"},
		{"host", bad(func(h *v1alpha1.ReplaceHeader) { h.Header = "Host" }), "reserved"},
		{"content-length", bad(func(h *v1alpha1.ReplaceHeader) { h.Header = "content-length" }), "reserved"},
		{"transfer-encoding", bad(func(h *v1alpha1.ReplaceHeader) { h.Header = "Transfer-Encoding" }), "reserved"},
		{"x-request-id", bad(func(h *v1alpha1.ReplaceHeader) { h.Header = "x-request-id" }), "reserved"},
		{"boxe header", bad(func(h *v1alpha1.ReplaceHeader) { h.Header = "boxe-deny-reason" }), "reserved"},
		{"boxe-sandbox-token (D52)", bad(func(h *v1alpha1.ReplaceHeader) { h.Header = "Boxe-Sandbox-Token" }), "reserved"},
		{"envoy header", bad(func(h *v1alpha1.ReplaceHeader) { h.Header = "x-envoy-original-path" }), "reserved"},
		{"prefix LF", bad(func(h *v1alpha1.ReplaceHeader) { h.Prefix = "Bearer\n" }), "replaceHeaders[0].prefix"},
		{"prefix CR", bad(func(h *v1alpha1.ReplaceHeader) { h.Prefix = "a\rb" }), "replaceHeaders[0].prefix"},
		{"prefix tab", bad(func(h *v1alpha1.ReplaceHeader) { h.Prefix = "a\tb" }), "replaceHeaders[0].prefix"},
		{"prefix NUL", bad(func(h *v1alpha1.ReplaceHeader) { h.Prefix = "a\x00" }), "replaceHeaders[0].prefix"},
		{"prefix DEL", bad(func(h *v1alpha1.ReplaceHeader) { h.Prefix = "a\x7f" }), "replaceHeaders[0].prefix"},
		{"prefix non-ASCII", bad(func(h *v1alpha1.ReplaceHeader) { h.Prefix = "Bé " }), "replaceHeaders[0].prefix"},
		{"prefix leading space", bad(func(h *v1alpha1.ReplaceHeader) { h.Prefix = " Bearer" }), "replaceHeaders[0].prefix"},
		{"prefix too long", bad(func(h *v1alpha1.ReplaceHeader) { h.Prefix = strings.Repeat("a", MaxPrefixBytes+1) }), "replaceHeaders[0].prefix"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := Compile([]*v1alpha1.EgressPolicy{pol("bad", tc.rule)})
			rs := p.Rejections()
			if len(rs) != 1 || rs[0].Reason != v1alpha1.ReasonInvalid || !strings.Contains(rs[0].Message, tc.msg) {
				t.Fatalf("rejections %+v, want Invalid mentioning %q", rs, tc.msg)
			}
			d := p.DecideRequest(req(tls("api.example.com", 443), "GET", "/"))
			if d.Verdict != Deny || d.Credential != nil {
				t.Fatalf("an invalid policy's host: %v/%s credential %v", d.Verdict, d.Reason, d.Credential)
			}
		})
	}
	// The longest prefix and the edge of the printable range are fine.
	ok := withCred(httpsRule("api.example.com"), "authorization", strings.Repeat("~", MaxPrefixBytes-1)+" ", "s", "k")
	mustAccept(t, Compile([]*v1alpha1.EgressPolicy{pol("ok", ok)}))
}

// TestCRDReservedHeaders holds the CRD's CEL list of reserved headers to the
// compiler's.
func TestCRDReservedHeaders(t *testing.T) {
	b, err := os.ReadFile("../../deploy/crd/boxe.samueltorres.github.io_egresspolicies.yaml")
	if err != nil {
		t.Fatal(err)
	}
	crd := strings.ReplaceAll(string(b), "''", "'") // YAML doubles single quotes
	for h := range reservedHeaders {
		if !strings.Contains(crd, "'"+h+"'") {
			t.Errorf("reserved header %q is not refused by the CRD schema", h)
		}
	}
	for _, p := range []string{"startsWith('boxe-')", "startsWith('x-envoy-')"} {
		if !strings.Contains(crd, p) {
			t.Errorf("CRD schema lacks %s", p)
		}
	}
}

// TestReplaceHeadersCompile (D92, D94): several headers on one rule, sorted
// by header whatever the order written; a credentialUri and a sandboxJwt
// mixed; the URI kept as written for the gateway to route; and the
// sandboxJwt audience checked against the install it is compiled for.
func TestReplaceHeadersCompile(t *testing.T) {
	p := Compile([]*v1alpha1.EgressPolicy{pol("a", withHeaders(httpsRule("api.example.com"),
		jwt("X-Caller", "https://api.example.com", 900),
		v1alpha1.ReplaceHeader{Header: "Authorization", Prefix: "Bearer ", CredentialURI: "boxe-secret://vault.example.com/kv/team/openai"},
	))})
	mustAccept(t, p)
	got := credOf(t, p, req(tls("api.example.com", 443), "GET", "/"))
	want := &Credential{Type: CredentialReplaceHeaders, Headers: []HeaderEffect{
		{Header: "authorization", Prefix: "Bearer ", URI: "boxe-secret://vault.example.com/kv/team/openai"},
		{Header: "x-caller", Prefix: "Bearer ", JWTAudience: "https://api.example.com", JWTExpirationSeconds: 900},
	}}
	if !Same(got, want) {
		t.Fatalf("credential %+v, want %+v", got, want)
	}
	if got.Headers[1].IsJWT() != true || got.Headers[0].IsJWT() {
		t.Error("IsJWT")
	}
	if s := got.String(); s != "replaceHeaders authorization from boxe-secret://vault.example.com/kv/team/openai, x-caller from a Sandbox Token (audience https://api.example.com, 900s)" {
		t.Errorf("String() = %q", s)
	}
	// The reservation follows the install: another install's ingress
	// audience is an ordinary audience here, and this one's is refused.
	in := Install{IngressDomain: "sb.example.org", IngressAudience: "my-ingress"}
	for aud, ok := range map[string]bool{DefaultIngressAudience: true, "my-ingress": false, "MY-INGRESS": false, "sts.amazonaws.com": false} {
		c := CompileInstall(in, []*v1alpha1.EgressPolicy{pol("a", withHeaders(httpsRule("api.example.com"), jwt("x", aud, 300)))}, nil)
		if accepted := len(c.Rejections()) == 0; accepted != ok {
			t.Errorf("audience %q under install %+v: accepted %v, want %v (%v)", aud, in, accepted, ok, c.Rejections())
		}
	}
	// A sandboxJwt rule may not name an ingress-domain host: that domain is
	// reached only through sandboxToken rules.
	c := Compile([]*v1alpha1.EgressPolicy{pol("a", withHeaders(httpsRule("8080-b.research.sandboxes.internal"), jwt("x", "aud", 300)))})
	if rs := c.Rejections(); len(rs) != 1 || !strings.Contains(rs[0].Message, "effects.sandboxToken") {
		t.Errorf("sandboxJwt on an ingress hostname: %+v", rs)
	}
}

// TestOneEffectKindPerRule (D92): replaceHeaders, resignAwsSigV4 and
// sandboxToken never combine on one rule.
func TestOneEffectKindPerRule(t *testing.T) {
	rh := []v1alpha1.ReplaceHeader{{Header: "x", CredentialURI: k8sURI("s", "k")}}
	aws := &v1alpha1.ResignAWSSigV4{CredentialURI: credentialuri.AWSRole("arn:aws:iam::123456789012:role/r")}
	st := &v1alpha1.SandboxTokenEffect{Audience: DefaultIngressAudience}
	for name, e := range map[string]*v1alpha1.Effects{
		"replaceHeaders and resignAwsSigV4": {ReplaceHeaders: rh, ResignAWSSigV4: aws},
		"replaceHeaders and sandboxToken":   {ReplaceHeaders: rh, SandboxToken: st},
		"resignAwsSigV4 and sandboxToken":   {ResignAWSSigV4: aws, SandboxToken: st},
		"all three":                         {ReplaceHeaders: rh, ResignAWSSigV4: aws, SandboxToken: st},
	} {
		p := Compile([]*v1alpha1.EgressPolicy{pol("a", withEffects(httpsRule("8080-b.research.sandboxes.internal"), e))})
		if rs := p.Rejections(); len(rs) != 1 || !strings.Contains(rs[0].Message, "exactly one of replaceHeaders, resignAwsSigV4, sandboxToken") {
			t.Errorf("%s: %+v", name, rs)
		}
	}
}
