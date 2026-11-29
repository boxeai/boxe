package policy

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/pathmatch"
)

// rt builds a route: methods space separated, paths space separated, or
// paths "-" for omitted.
func rt(methods, paths string) v1alpha1.Route {
	r := v1alpha1.Route{}
	for m := range strings.FieldsSeq(methods) {
		r.Methods = append(r.Methods, v1alpha1.Method(m))
	}
	if paths != "-" {
		r.Paths = strings.Fields(paths)
		if r.Paths == nil {
			r.Paths = []string{}
		}
	}
	return r
}

func ci(r v1alpha1.Route) v1alpha1.Route { r.CaseInsensitive = true; return r }

// withRoutes sets the routes of an http or https rule. Called with no
// routes it sets routes: [], which allows nothing.
func withRoutes(rule v1alpha1.EgressRule, routes ...v1alpha1.Route) v1alpha1.EgressRule {
	if routes == nil {
		routes = []v1alpha1.Route{}
	}
	switch {
	case rule.HTTP != nil:
		rule.HTTP.Routes = routes
	case rule.HTTPS != nil:
		rule.HTTPS.Routes = routes
	default:
		panic("routes on a rule that has none")
	}
	return rule
}

func req(in Input, method, path string) Request {
	return Request{Input: in, Method: method, Path: path}
}

type requestCase struct {
	name    string
	req     Request
	verdict Verdict
	reason  Reason
	// rule is the deciding rule as "policy rules[i] host:port", or "" to
	// not check it.
	rule    string
	pattern string
}

func runRequests(t *testing.T, p *Policy, cases []requestCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := p.DecideRequest(tc.req)
			if got.Verdict != tc.verdict || got.Reason != tc.reason {
				t.Fatalf("DecideRequest(%+v) = %v/%s (rule %v, path error %v), want %v/%s",
					tc.req, got.Verdict, got.Reason, got.Rule, got.PathError, tc.verdict, tc.reason)
			}
			if got.Verdict != Deny && got.Verdict != Inspect {
				t.Fatalf("a request verdict is Inspect or Deny, got %v", got.Verdict)
			}
			if (got.Verdict == Deny) != (got.Reason != ReasonAllowed) {
				t.Fatalf("verdict %v with reason %s", got.Verdict, got.Reason)
			}
			if (got.Reason == ReasonPathNotCanonical) != (got.PathError != nil) {
				t.Fatalf("reason %s with path error %v", got.Reason, got.PathError)
			}
			if tc.rule != "" {
				var rule string
				if got.Rule != nil {
					rule = got.Rule.Policy.Name + " " + strings.TrimPrefix(got.Rule.String(), got.Rule.Policy.String()+" ")
				}
				if rule != tc.rule {
					t.Fatalf("deciding rule = %q, want %q", rule, tc.rule)
				}
			}
			if got.Pattern != tc.pattern {
				t.Fatalf("pattern = %q, want %q", got.Pattern, tc.pattern)
			}
		})
	}
}

func mustAccept(t *testing.T, p *Policy) {
	t.Helper()
	if r := p.Rejections(); len(r) != 0 {
		t.Fatalf("unexpected rejections: %+v", r)
	}
}

// TestRoutesOmittedEmptyAndPathsOmitted: routes omitted allows any method and
// path; paths omitted allows any path; an empty routes list allows nothing.
func TestRoutesOmittedEmptyAndPathsOmitted(t *testing.T) {
	p := Compile([]*v1alpha1.EgressPolicy{
		pol("p",
			httpsRule("open.example.com"),
			withRoutes(httpsRule("none.example.com")),
			withRoutes(httpsRule("get.example.com"), rt("GET HEAD", "-")),
			withRoutes(httpRule("plain.example.com"), rt("POST", "-")),
			httpRule("plainopen.example.com"),
		),
	})
	mustAccept(t, p)
	open := tls("open.example.com", 443)
	none := tls("none.example.com", 443)
	get := tls("get.example.com", 443)
	runRequests(t, p, []requestCase{
		{"routes omitted: GET", req(open, "GET", "/"), Inspect, ReasonAllowed, "p rules[0].https open.example.com:443", ""},
		{"routes omitted: DELETE anywhere", req(open, "DELETE", "/a/b/c"), Inspect, ReasonAllowed, "", ""},
		{"routes omitted: a method routes do not support", req(open, "PROPFIND", "/"), Inspect, ReasonAllowed, "", ""},
		{"routes omitted: lowercase method", req(open, "get", "/"), Inspect, ReasonAllowed, "", ""},
		{"routes omitted: a non-canonical path is not checked", req(open, "GET", "/a/../b"), Inspect, ReasonAllowed, "", ""},
		{"routes omitted: an encoded slash is not checked", req(open, "GET", "/a%2Fb"), Inspect, ReasonAllowed, "", ""},
		{"routes omitted on http", req(plain("plainopen.example.com", 80), "PUT", "/x"), Inspect, ReasonAllowed, "", ""},

		{"routes []: GET /", req(none, "GET", "/"), Deny, ReasonNoMatchingRoute, "p rules[1].https none.example.com:443", ""},
		{"routes []: POST", req(none, "POST", "/v1"), Deny, ReasonNoMatchingRoute, "", ""},
		{"routes []: non-canonical path", req(none, "GET", "//"), Deny, ReasonPathNotCanonical, "", ""},

		{"paths omitted: GET anywhere", req(get, "GET", "/any/path/at/all"), Inspect, ReasonAllowed, "p rules[2].https get.example.com:443", ""},
		{"paths omitted: HEAD /", req(get, "HEAD", "/"), Inspect, ReasonAllowed, "", ""},
		{"paths omitted: trailing slash", req(get, "GET", "/a/"), Inspect, ReasonAllowed, "", ""},
		{"paths omitted: other method", req(get, "POST", "/a"), Deny, ReasonNoMatchingRoute, "p rules[2].https get.example.com:443", ""},
		{"paths omitted: methods are case-sensitive", req(get, "get", "/a"), Deny, ReasonNoMatchingRoute, "", ""},
		{"paths omitted: still canonical", req(get, "GET", "/a/./b"), Deny, ReasonPathNotCanonical, "", ""},
		{"paths omitted on http", req(plain("plain.example.com", 80), "POST", "/x"), Inspect, ReasonAllowed, "p rules[3].http plain.example.com:80", ""},
		{"paths omitted on http: other method", req(plain("plain.example.com", 80), "GET", "/x"), Deny, ReasonNoMatchingRoute, "", ""},
	})
	// Connections are decided by host alone.
	runDecide(t, p, []decideCase{
		{"a host whose rules allow no request is still inspected", none, Inspect, ReasonAllowed, "p rules[1].https none.example.com:443"},
	})
}

// TestRouteTemplates: literals, "*", "**" and one trailing slash, by
// ate-gress's rules, and caseInsensitive.
func TestRouteTemplates(t *testing.T) {
	p := Compile([]*v1alpha1.EgressPolicy{
		pol("p",
			withRoutes(httpsRule("api.example.com"),
				rt("POST", "/v1/messages /v1/messages/count_tokens"),
				rt("GET", "/repos/acme/* /repos/acme/*/**"),
				rt("GET", "/v2/"),
				rt("GET", "/"),
				rt("PUT", "/a/*/c"),
			),
			withRoutes(httpsRule("gh.example.com"), ci(rt("GET", "/repos/Acme/*"))),
			withRoutes(httpsRule("all.example.com"), rt("GET", "/**")),
		),
	})
	mustAccept(t, p)
	api := tls("api.example.com", 443)
	gh := tls("gh.example.com", 443)
	all := tls("all.example.com", 443)
	runRequests(t, p, []requestCase{
		{"literal", req(api, "POST", "/v1/messages"), Inspect, ReasonAllowed, "p rules[0].https api.example.com:443", "/v1/messages"},
		{"second literal", req(api, "POST", "/v1/messages/count_tokens"), Inspect, ReasonAllowed, "", "/v1/messages/count_tokens"},
		{"literal is not a prefix", req(api, "POST", "/v1/messages/x"), Deny, ReasonNoMatchingRoute, "", ""},
		{"literal is not a prefix of a segment", req(api, "POST", "/v1/messagesx"), Deny, ReasonNoMatchingRoute, "", ""},
		{"literal does not take a trailing slash", req(api, "POST", "/v1/messages/"), Deny, ReasonNoMatchingRoute, "", ""},
		{"literal is case-sensitive", req(api, "POST", "/V1/messages"), Deny, ReasonNoMatchingRoute, "", ""},
		{"method must be in the route", req(api, "GET", "/v1/messages"), Deny, ReasonNoMatchingRoute, "", ""},
		{"star is one segment", req(api, "GET", "/repos/acme/widgets"), Inspect, ReasonAllowed, "", "/repos/acme/*"},
		{"star does not match nothing", req(api, "GET", "/repos/acme/"), Deny, ReasonNoMatchingRoute, "", ""},
		{"star does not match the bare parent", req(api, "GET", "/repos/acme"), Deny, ReasonNoMatchingRoute, "", ""},
		{"double star is one or more", req(api, "GET", "/repos/acme/widgets/pulls"), Inspect, ReasonAllowed, "", "/repos/acme/*/**"},
		{"double star is several", req(api, "GET", "/repos/acme/widgets/git/refs/heads/main"), Inspect, ReasonAllowed, "", "/repos/acme/*/**"},
		{"double star is not zero", req(api, "GET", "/repos/acme/widgets/"), Deny, ReasonNoMatchingRoute, "", ""},
		{"another org", req(api, "GET", "/repos/evil/widgets"), Deny, ReasonNoMatchingRoute, "", ""},
		{"star in the middle", req(api, "PUT", "/a/b/c"), Inspect, ReasonAllowed, "", "/a/*/c"},
		{"star in the middle is one segment", req(api, "PUT", "/a/b/b/c"), Deny, ReasonNoMatchingRoute, "", ""},
		{"trailing slash template", req(api, "GET", "/v2/"), Inspect, ReasonAllowed, "", "/v2/"},
		{"trailing slash template needs the slash", req(api, "GET", "/v2"), Deny, ReasonNoMatchingRoute, "", ""},
		{"trailing slash is only one", req(api, "GET", "/v2//"), Deny, ReasonPathNotCanonical, "", ""},
		{"root", req(api, "GET", "/"), Inspect, ReasonAllowed, "", "/"},
		{"root is only root", req(api, "GET", "/x"), Deny, ReasonNoMatchingRoute, "", ""},
		{"case-insensitive literal", req(gh, "GET", "/REPOS/acme/x"), Inspect, ReasonAllowed, "p rules[1].https gh.example.com:443", "/repos/Acme/*"},
		{"case-insensitive is ASCII only", req(gh, "GET", "/repos/Acme/x"), Inspect, ReasonAllowed, "", "/repos/Acme/*"},
		{"case-insensitive does not widen structure", req(gh, "GET", "/repos/acme/x/y"), Deny, ReasonNoMatchingRoute, "", ""},
		{"/** is everything but root", req(all, "GET", "/a/b"), Inspect, ReasonAllowed, "", "/**"},
		{"/** does not match root", req(all, "GET", "/"), Deny, ReasonNoMatchingRoute, "", ""},
		{"/** does not match a trailing slash", req(all, "GET", "/a/"), Deny, ReasonNoMatchingRoute, "", ""},
	})
}

// TestNonCanonicalPathsDenied: on hosts with routes, paths an upstream could
// read differently are denied, whatever the routes say.
func TestNonCanonicalPathsDenied(t *testing.T) {
	p := Compile([]*v1alpha1.EgressPolicy{
		pol("p",
			withRoutes(httpsRule("api.example.com"), rt("GET", "/**"), rt("GET", "/")),
			withRoutes(httpsRule("any.example.com"), rt("GET", "-")),
		),
	})
	mustAccept(t, p)
	paths := []struct {
		path string
		err  error
	}{
		{"/a%2Fb", pathmatch.ErrForbiddenEscape},
		{"/a%2fb", pathmatch.ErrForbiddenEscape},
		{"/a%5Cb", pathmatch.ErrForbiddenEscape},
		{"/a%5cb", pathmatch.ErrForbiddenEscape},
		{`/a\b`, pathmatch.ErrInvalidByte},
		{"/a%2Eb", pathmatch.ErrForbiddenEscape},
		{"/%2e%2e/admin", pathmatch.ErrForbiddenEscape},
		{"/a%3Bb", pathmatch.ErrForbiddenEscape},
		{"/a%25b", pathmatch.ErrForbiddenEscape},
		{"/a%00b", pathmatch.ErrForbiddenEscape},
		{"/a%zzb", pathmatch.ErrMalformedEscape},
		{"/a%2", pathmatch.ErrMalformedEscape},
		{"/a/../b", pathmatch.ErrDotSegment},
		{"/a/./b", pathmatch.ErrDotSegment},
		{"/..", pathmatch.ErrDotSegment},
		{"/.", pathmatch.ErrDotSegment},
		{"/a/..;x/b", pathmatch.ErrDotSegment},
		{"/a/;x/b", pathmatch.ErrEmptySegment},
		{"//a", pathmatch.ErrEmptySegment},
		{"/a//b", pathmatch.ErrEmptySegment},
		{"/a//", pathmatch.ErrEmptySegment},
		{"/café", pathmatch.ErrInvalidByte},
		{"/a\x80", pathmatch.ErrInvalidByte},
		{"/a b", pathmatch.ErrInvalidByte},
		{"/a#b", pathmatch.ErrInvalidByte},
		{"/a\x00", pathmatch.ErrInvalidByte},
		{"a/b", pathmatch.ErrNotAbsolute},
		{"*", pathmatch.ErrNotAbsolute},
		{"", pathmatch.ErrNotAbsolute},
		{"http://api.example.com/a", pathmatch.ErrNotAbsolute},
	}
	for _, host := range []string{"api.example.com", "any.example.com"} {
		for _, tc := range paths {
			t.Run(host+" "+tc.path, func(t *testing.T) {
				got := p.DecideRequest(req(tls(host, 443), "GET", tc.path))
				if got.Verdict != Deny || got.Reason != ReasonPathNotCanonical || !errors.Is(got.PathError, tc.err) {
					t.Fatalf("DecideRequest(%q) = %v/%s (%v), want Deny/%s (%v)", tc.path, got.Verdict, got.Reason, got.PathError, ReasonPathNotCanonical, tc.err)
				}
				if got.Rule == nil {
					t.Fatal("a route denial names the host's rule")
				}
			})
		}
	}
	// Canonical forms of similar paths are allowed, so the denials above are
	// about the encoding, not the characters.
	runRequests(t, p, []requestCase{
		{"plain segments", req(tls("api.example.com", 443), "GET", "/a/b"), Inspect, ReasonAllowed, "", "/**"},
		{"three dots are a name", req(tls("api.example.com", 443), "GET", "/.../b"), Inspect, ReasonAllowed, "", "/**"},
		{"a dot inside a name", req(tls("api.example.com", 443), "GET", "/a.b/.c"), Inspect, ReasonAllowed, "", "/**"},
		{"an escaped letter", req(tls("api.example.com", 443), "GET", "/%41"), Inspect, ReasonAllowed, "", "/**"},
		{"a path parameter on a name", req(tls("api.example.com", 443), "GET", "/a;v=1"), Inspect, ReasonAllowed, "", "/**"},
		{"one trailing slash", req(tls("any.example.com", 443), "GET", "/a/"), Inspect, ReasonAllowed, "", ""},
	})
}

// TestRouteUnion: routes add up across rules and policies naming the same
// host pattern and port; other ports, legs and less specific patterns do not
// contribute.
func TestRouteUnion(t *testing.T) {
	p := Compile([]*v1alpha1.EgressPolicy{
		pol("a",
			withRoutes(httpsRule("api.example.com"), rt("GET", "/a")),
			withRoutes(httpsRule("api.example.com other.example.com"), rt("GET", "/b")),
			withRoutes(httpsRule("api.example.com", 8443), rt("GET", "/port")),
			withRoutes(httpsRule("*.example.com"), rt("GET", "/wild")),
			withRoutes(httpRule("api.example.com"), rt("GET", "/plain")),
		),
		pol("b",
			withRoutes(httpsRule("api.example.com"), rt("POST", "/c")),
			withRoutes(httpsRule("other.example.com")),
		),
		pol("c", withRoutes(httpsRule("api.example.com"))),
	})
	mustAccept(t, p)
	api := tls("api.example.com", 443)
	runRequests(t, p, []requestCase{
		{"first rule", req(api, "GET", "/a"), Inspect, ReasonAllowed, "a rules[0].https api.example.com:443", "/a"},
		{"second rule of the same policy", req(api, "GET", "/b"), Inspect, ReasonAllowed, "a rules[1].https api.example.com:443", "/b"},
		{"another policy", req(api, "POST", "/c"), Inspect, ReasonAllowed, "b rules[0].https api.example.com:443", "/c"},
		{"methods do not mix across routes", req(api, "POST", "/a"), Deny, ReasonNoMatchingRoute, "a rules[0].https api.example.com:443", ""},
		{"routes: [] in another policy takes nothing away", req(api, "GET", "/a"), Inspect, ReasonAllowed, "", "/a"},
		{"another port's routes do not apply", req(api, "GET", "/port"), Deny, ReasonNoMatchingRoute, "", ""},
		{"routes on their own port", req(tls("api.example.com", 8443), "GET", "/port"), Inspect, ReasonAllowed, "a rules[2].https api.example.com:8443", "/port"},
		{"own port does not take the default port's", req(tls("api.example.com", 8443), "GET", "/a"), Deny, ReasonNoMatchingRoute, "", ""},
		{"a less specific pattern's routes do not apply", req(api, "GET", "/wild"), Deny, ReasonNoMatchingRoute, "", ""},
		{"the wildcard decides where it is the most specific", req(tls("x.example.com", 443), "GET", "/wild"), Inspect, ReasonAllowed, "a rules[3].https *.example.com:443", "/wild"},
		{"the cleartext leg's routes do not apply to TLS", req(api, "GET", "/plain"), Deny, ReasonNoMatchingRoute, "", ""},
		{"cleartext has its own", req(plain("api.example.com", 80), "GET", "/plain"), Inspect, ReasonAllowed, "a rules[4].http api.example.com:80", "/plain"},
		{"cleartext does not take TLS's", req(plain("api.example.com", 80), "GET", "/a"), Deny, ReasonNoMatchingRoute, "", ""},
		{"a host in a multi-host rule", req(tls("other.example.com", 443), "GET", "/b"), Inspect, ReasonAllowed, "a rules[1].https other.example.com:443", "/b"},
		{"same, other path", req(tls("other.example.com", 443), "GET", "/a"), Deny, ReasonNoMatchingRoute, "a rules[1].https other.example.com:443", ""},
	})

	// A rule with no routes, anywhere in the union, allows every request.
	q := Compile([]*v1alpha1.EgressPolicy{
		pol("a", withRoutes(httpsRule("api.example.com"), rt("GET", "/a"))),
		pol("b", httpsRule("api.example.com")),
	})
	mustAccept(t, q)
	runRequests(t, q, []requestCase{
		{"no-routes rule allows any request", req(api, "DELETE", "/z"), Inspect, ReasonAllowed, "b rules[0].https api.example.com:443", ""},
		{"and skips the path check", req(api, "GET", "/a/../z"), Inspect, ReasonAllowed, "b rules[0].https api.example.com:443", ""},
	})
}

// TestQueryIgnored: the query string takes no part in matching.
func TestQueryIgnored(t *testing.T) {
	p := Compile([]*v1alpha1.EgressPolicy{
		pol("p", withRoutes(httpsRule("api.example.com"), rt("POST", "/v1/messages"), rt("GET", "/v2/"))),
	})
	mustAccept(t, p)
	api := tls("api.example.com", 443)
	runRequests(t, p, []requestCase{
		{"query on an allowed path", req(api, "POST", "/v1/messages?beta=true"), Inspect, ReasonAllowed, "", "/v1/messages"},
		{"empty query", req(api, "POST", "/v1/messages?"), Inspect, ReasonAllowed, "", "/v1/messages"},
		{"query that looks like a path", req(api, "POST", "/v1/messages?/../admin"), Inspect, ReasonAllowed, "", "/v1/messages"},
		{"query with encoded bytes", req(api, "POST", "/v1/messages?x=%2F%2E%2E"), Inspect, ReasonAllowed, "", "/v1/messages"},
		{"allowed path in the query does not allow", req(api, "POST", "/admin?/v1/messages"), Deny, ReasonNoMatchingRoute, "", ""},
		{"trailing slash before the query", req(api, "GET", "/v2/?x=1"), Inspect, ReasonAllowed, "", "/v2/"},
		{"query alone", req(api, "POST", "?/v1/messages"), Deny, ReasonPathNotCanonical, "", ""},
	})
}

// TestRequestOnOtherVerdicts: DecideRequest denies what Decide does not
// inspect, keeping Decide's reasons.
func TestRequestOnOtherVerdicts(t *testing.T) {
	p := Compile([]*v1alpha1.EgressPolicy{
		pol("pass", passRule("pinned.example.com", 443)),
		pol("open", httpsRule("api.example.com")),
		pol("rej-1", withRoutes(httpsRule("conflict.example.com"), rt("GET", "/**"))),
		pol("rej-2", passRule("conflict.example.com", 443)),
	})
	runRequests(t, p, []requestCase{
		{"passthrough host", req(tls("pinned.example.com", 443), "GET", "/"), Deny, ReasonNoMatchingRule, "", ""},
		{"uncovered host", req(tls("nope.example.com", 443), "GET", "/"), Deny, ReasonNoMatchingRule, "", ""},
		{"uncovered port", req(tls("api.example.com", 8443), "GET", "/"), Deny, ReasonNoMatchingRule, "", ""},
		{"rejected host", req(tls("conflict.example.com", 443), "GET", "/a"), Deny, ReasonPolicyRejected, "rej-1 rules[0].https conflict.example.com:443", ""},
		{"invalid host", req(tls("a..b", 443), "GET", "/"), Deny, ReasonInvalidHost, "", ""},
		{"no host", req(tls("", 443), "GET", "/"), Deny, ReasonNoServerName, "", ""},
	})
	if got := (*Policy)(nil).DecideRequest(req(tls("api.example.com", 443), "GET", "/")); got.Verdict != Deny || got.Reason != ReasonNoPolicy {
		t.Fatalf("nil policy: %v/%s", got.Verdict, got.Reason)
	}
}

// TestInvalidRoutesReject: a route the compiler refuses rejects the whole
// policy, which then keeps denying its hosts; its valid routes are not kept.
func TestInvalidRoutesReject(t *testing.T) {
	for _, tc := range []struct {
		name  string
		route v1alpha1.Route
		msg   string
	}{
		{"no methods", rt("", "/a"), "methods: at least one method"},
		{"unknown method", rt("TRACE", "/a"), `methods: "TRACE" is not a supported method`},
		{"lowercase method", rt("get", "/a"), `methods: "get" is not a supported method`},
		{"empty paths", rt("GET", ""), "paths: at least one path is required"},
		{"relative path", rt("GET", "a"), `paths: "a"`},
		{"double star in the middle", rt("GET", "/a/**/b"), `paths: "/a/**/b"`},
		{"percent in a literal", rt("GET", "/a%2Fb"), `paths: "/a%2Fb"`},
		{"dot segment", rt("GET", "/a/../b"), `paths: "/a/../b"`},
		{"partial star", rt("GET", "/a*"), `paths: "/a*"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := Compile([]*v1alpha1.EgressPolicy{
				pol("bad", withRoutes(httpsRule("api.example.com"), rt("GET", "/ok"), tc.route)),
				pol("wild", httpsRule("*.example.com")),
			})
			rej := p.Rejections()
			if len(rej) != 1 || rej[0].Policy.Name != "bad" || rej[0].Reason != v1alpha1.ReasonInvalid {
				t.Fatalf("rejections = %+v", rej)
			}
			if !strings.Contains(rej[0].Message, "spec.rules[0].https.routes[1]: "+tc.msg) {
				t.Fatalf("message %q lacks %q", rej[0].Message, tc.msg)
			}
			runRequests(t, p, []requestCase{
				{"valid route is not kept", req(tls("api.example.com", 443), "GET", "/ok"), Deny, ReasonPolicyRejected, "bad rules[0].https api.example.com:443", ""},
				{"the wildcard does not take over", req(tls("api.example.com", 443), "DELETE", "/x"), Deny, ReasonPolicyRejected, "", ""},
			})
		})
	}
}

// TestCRDRouteSchema keeps the generated CRD's method enum equal to
// parseMethod's set.
func TestCRDRouteSchema(t *testing.T) {
	b, err := os.ReadFile(crdFile)
	if err != nil {
		t.Fatal(err)
	}
	methods := []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
	want := "enum:\n"
	for _, m := range methods {
		want += "                                  - " + m + "\n"
		if _, ok := parseMethod(m); !ok {
			t.Errorf("parseMethod refuses %s", m)
		}
	}
	if !strings.Contains(string(b), want) {
		t.Errorf("generated CRD lacks the method enum %v; run make generate or update this test", methods)
	}
	for _, m := range []string{"TRACE", "CONNECT", "get", ""} {
		if _, ok := parseMethod(m); ok {
			t.Errorf("parseMethod accepts %q", m)
		}
	}
}

// FuzzDecideRequest checks DecideRequest's invariants on arbitrary requests:
// on a host whose rules all have routes, an allowed request has a canonical
// path and a method of the allowed route; nothing is ever Passthrough.
func FuzzDecideRequest(f *testing.F) {
	f.Add("GET", "/repos/acme/x")
	f.Add("POST", "/v1/messages?x")
	f.Add("GET", "/a/../b")
	f.Add("get", "/")
	p := Compile([]*v1alpha1.EgressPolicy{
		pol("p",
			withRoutes(httpsRule("api.example.com"), rt("POST", "/v1/messages"), ci(rt("GET HEAD", "/repos/acme/* /repos/acme/*/**")), rt("DELETE", "-")),
			httpsRule("open.example.com"),
		),
	})
	f.Fuzz(func(t *testing.T, method, path string) {
		d := p.DecideRequest(req(tls("api.example.com", 443), method, path))
		if d.Verdict == Inspect {
			c, err := pathmatch.Canonicalize(path)
			if err != nil {
				t.Fatalf("allowed %s %q, which is not canonical (%v)", method, path, err)
			}
			switch {
			case method == "DELETE" && d.Pattern == "":
			case method == "POST" && d.Pattern == "/v1/messages" && c == "/v1/messages":
			case (method == "GET" || method == "HEAD") && strings.HasPrefix(strings.ToLower(c), "/repos/acme/"):
			default:
				t.Fatalf("allowed %s %q by %q", method, path, d.Pattern)
			}
		} else if d.Verdict != Deny {
			t.Fatalf("verdict %v", d.Verdict)
		}
		if o := p.DecideRequest(req(tls("open.example.com", 443), method, path)); o.Verdict != Inspect {
			t.Fatalf("a host with no routes denied %s %q: %s", method, path, o.Reason)
		}
	})
}
