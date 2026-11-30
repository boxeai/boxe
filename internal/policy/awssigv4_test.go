package policy

import (
	"os"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/credentialuri"
)

const testRole = "arn:aws:iam::123456789012:role/research-sandbox"

// withAWS sets a resignAwsSigV4 effect on an https (or, for the negative
// cases, http) rule.
func withAWS(rule v1alpha1.EgressRule, a v1alpha1.ResignAWSSigV4) v1alpha1.EgressRule {
	return withEffects(rule, &v1alpha1.Effects{ResignAWSSigV4: &a})
}

// role is the aws.boxe.dev URI of a role (D93).
func role(arn string) v1alpha1.ResignAWSSigV4 {
	return v1alpha1.ResignAWSSigV4{CredentialURI: credentialuri.AWSRole(arn)}
}

// static is the k8s.boxe.dev URI of static keys in the test namespace.
func static(name string) v1alpha1.ResignAWSSigV4 {
	return v1alpha1.ResignAWSSigV4{CredentialURI: credentialuri.K8s(ns, name)}
}

func TestAWSSigV4Compiles(t *testing.T) {
	ep := static("minio-keys")
	ep.Endpoint = &v1alpha1.AWSEndpoint{Region: "us-east-1", Service: "s3"}
	p := Compile([]*v1alpha1.EgressPolicy{pol("a",
		withAWS(httpsRule("*.s3.eu-west-1.amazonaws.com"), role(testRole)),
		withAWS(httpsRule("store.example.com"), ep),
		withCred(httpsRule("api.example.com"), "Authorization", "Bearer ", "s", "k"),
	)})
	mustAccept(t, p)
	got := credOf(t, p, req(tls("bk.s3.eu-west-1.amazonaws.com", 443), "PUT", "/key"))
	if want := (&Credential{Type: CredentialAWSSigV4, URI: credentialuri.AWSRole(testRole)}); !Same(got, want) {
		t.Errorf("role rule: %+v, want %+v", got, want)
	}
	got = credOf(t, p, req(tls("store.example.com", 443), "GET", "/"))
	want := &Credential{Type: CredentialAWSSigV4, URI: "boxe-secret://k8s.boxe.dev/research/minio-keys",
		Endpoint: AWSEndpoint{Region: "us-east-1", Service: "s3"}}
	if !Same(got, want) {
		t.Errorf("static rule: %+v, want %+v", got, want)
	}
	if got.String() != "resignAwsSigV4 from boxe-secret://k8s.boxe.dev/research/minio-keys (endpoint us-east-1/s3)" {
		t.Errorf("String() = %q", got.String())
	}
	// Authorization is not reserved: a header credential may write it.
	if got := credOf(t, p, req(tls("api.example.com", 443), "GET", "/")); got == nil || got.Type != CredentialReplaceHeaders || got.Headers[0].Header != "authorization" {
		t.Errorf("header rule: %+v", got)
	}
}

func TestAWSSigV4Invalid(t *testing.T) {
	badEP := role(testRole)
	badEP.Endpoint = &v1alpha1.AWSEndpoint{Region: "US-EAST-1", Service: "s3"}
	noSvc := role(testRole)
	noSvc.Endpoint = &v1alpha1.AWSEndpoint{Region: "us-east-1"}
	headerAndAWS := withCred(httpsRule("a.example.com"), "x-api-key", "", "s", "k")
	a := role(testRole)
	headerAndAWS.HTTPS.Effects.ResignAWSSigV4 = &a
	cases := []struct {
		name string
		rule v1alpha1.EgressRule
		msg  string
	}{
		{"on an http rule", withAWS(httpRule("a.example.com"), role(testRole)), "https rules only"},
		{"replaceHeaders and resignAwsSigV4 on one rule", headerAndAWS, "exactly one of replaceHeaders, resignAwsSigV4"},
		{"no URI", withAWS(httpsRule("a.example.com"), v1alpha1.ResignAWSSigV4{}), "credentialUri: is empty"},
		{"bad URI", withAWS(httpsRule("a.example.com"), v1alpha1.ResignAWSSigV4{CredentialURI: "boxe-secret://aws.boxe.dev/role"}), "credentialUri"},
		{"a raw ARN", withAWS(httpsRule("a.example.com"), v1alpha1.ResignAWSSigV4{CredentialURI: testRole}), "credentialUri"},
		{"endpoint region", withAWS(httpsRule("a.example.com"), badEP), "endpoint.region"},
		{"endpoint without service", withAWS(httpsRule("a.example.com"), noSvc), "endpoint.service"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := Compile([]*v1alpha1.EgressPolicy{pol("bad", tc.rule)})
			rs := p.Rejections()
			if len(rs) != 1 || rs[0].Reason != v1alpha1.ReasonInvalid || !strings.Contains(rs[0].Message, tc.msg) {
				t.Fatalf("rejections %+v, want Invalid mentioning %q", rs, tc.msg)
			}
			if d := p.DecideRequest(req(tls("a.example.com", 443), "GET", "/")); d.Verdict != Deny || d.Credential != nil {
				t.Fatalf("an invalid policy's host: %v/%s credential %v", d.Verdict, d.Reason, d.Credential)
			}
		})
	}
}

// TestAWSSigV4Conflicts: an awsSigV4 credential is one more credential for
// D50: a slot whose rules disagree (header versus awsSigV4, two roles, a
// role versus static keys, other endpoints, awsSigV4 versus none) rejects
// every policy involved.
func TestAWSSigV4Conflicts(t *testing.T) {
	host := "bk.s3.eu-west-1.amazonaws.com"
	epA, epB := role(testRole), role(testRole)
	epA.Endpoint = &v1alpha1.AWSEndpoint{Region: "eu-west-1", Service: "s3"}
	epB.Endpoint = &v1alpha1.AWSEndpoint{Region: "us-east-1", Service: "s3"}
	cases := []struct {
		name     string
		a, b     v1alpha1.EgressRule
		conflict bool
		message  string
	}{
		{"header versus awsSigV4", withCred(httpsRule(host), "authorization", "", "s", "k"), withAWS(httpsRule(host), role(testRole)), true,
			host + ":443 is named with different credentials: credential replaceHeaders authorization from boxe-secret://k8s.boxe.dev/research/s/k on https rule research/a rules[0], credential resignAwsSigV4 from boxe-secret://aws.boxe.dev/role/" + testRole + " on https rule research/b rules[0]"},
		{"two roles", withAWS(httpsRule(host), role(testRole)), withAWS(httpsRule(host), role(testRole+"-2")), true, ""},
		{"role versus static keys", withAWS(httpsRule(host), role(testRole)), withAWS(httpsRule(host), static("s")), true, ""},
		{"other static Secrets", withAWS(httpsRule(host), static("s")), withAWS(httpsRule(host), static("t")), true, ""},
		{"other endpoints", withAWS(httpsRule(host), epA), withAWS(httpsRule(host), epB), true, ""},
		{"endpoint versus none", withAWS(httpsRule(host), epA), withAWS(httpsRule(host), role(testRole)), true, ""},
		{"awsSigV4 versus none", withAWS(httpsRule(host), role(testRole)), withRoutes(httpsRule(host), rt("GET", "/x")), true,
			"none on https rule research/b rules[0]"},
		{"the same role", withAWS(httpsRule(host), role(testRole)), withAWS(withRoutes(httpsRule(host), rt("GET", "/x")), role(testRole)), false, ""},
		{"other port", withAWS(httpsRule(host), role(testRole)), withCred(httpsRule(host, 8443), "authorization", "", "s", "k"), false, ""},
		{"less specific pattern", withAWS(httpsRule(host), role(testRole)), withCred(httpsRule("*.s3.eu-west-1.amazonaws.com"), "authorization", "", "s", "k"), false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := Compile([]*v1alpha1.EgressPolicy{pol("a", tc.a), pol("b", tc.b)})
			rs := p.Rejections()
			if !tc.conflict {
				mustAccept(t, p)
				return
			}
			if len(rs) != 2 {
				t.Fatalf("rejections %+v, want both policies", rs)
			}
			for _, r := range rs {
				if r.Reason != v1alpha1.ReasonConflict || !strings.Contains(r.Message, tc.message) {
					t.Errorf("%s: %s %q, want Conflict mentioning %q", r.Policy, r.Reason, r.Message, tc.message)
				}
			}
			if d := p.DecideRequest(req(tls(host, 443), "GET", "/x")); d.Verdict != Deny || d.Credential != nil {
				t.Errorf("after the conflict: %v/%s credential %v", d.Verdict, d.Reason, d.Credential)
			}
		})
	}
}

// TestSigV4HeadersReserved: a header credential cannot write the headers
// the gateway signs (D52 extended by P3.4), and Authorization stays free.
func TestSigV4HeadersReserved(t *testing.T) {
	for _, h := range []string{"X-Amz-Date", "x-amz-security-token", "X-AMZ-CONTENT-SHA256"} {
		p := Compile([]*v1alpha1.EgressPolicy{pol("a", withCred(httpsRule("a.example.com"), h, "", "s", "k"))})
		if rs := p.Rejections(); len(rs) != 1 || !strings.Contains(rs[0].Message, "reserved") {
			t.Errorf("%s: rejections %+v, want reserved", h, rs)
		}
	}
	for _, h := range []string{"Authorization", "x-amz-target", "x-amz-meta-x"} {
		mustAccept(t, Compile([]*v1alpha1.EgressPolicy{pol("a", withCred(httpsRule("a.example.com"), h, "", "s", "k"))}))
	}
}

// TestAWSSampleCompiles: the sample policy
// (examples/egress-policies/aws-role.yaml) is accepted and gives each
// regional host its rule's credential.
func TestAWSSampleCompiles(t *testing.T) {
	b, err := os.ReadFile("../../examples/egress-policies/aws-role.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var p v1alpha1.EgressPolicy
	if err := yaml.UnmarshalStrict(b, &p); err != nil {
		t.Fatal(err)
	}
	p.Namespace = ns
	c := Compile([]*v1alpha1.EgressPolicy{&p})
	mustAccept(t, c)
	if got := credOf(t, c, req(tls("research-data.s3.eu-west-1.amazonaws.com", 443), "PUT", "/k")); got == nil || got.Type != CredentialAWSSigV4 || !strings.HasPrefix(got.URI, "boxe-secret://aws.boxe.dev/role/") {
		t.Errorf("bucket: %v", got)
	}
	if d := c.DecideRequest(req(tls("s3.eu-west-1.amazonaws.com", 443), "GET", "/other-bucket/k")); d.Verdict != Deny {
		t.Errorf("path-style other bucket: %v", d.Verdict)
	}
}

// TestCredentialSlotRefusesTrace (D59): on a slot whose rules carry a
// credential, header or awsSigV4, TRACE and CONNECT are a route denial in
// any case, even on a rule without routes; in Audit a would-deny with no
// credential. Slots without a credential are unaffected.
func TestCredentialSlotRefusesTrace(t *testing.T) {
	for _, tc := range []struct {
		name string
		rule v1alpha1.EgressRule
	}{
		{"resignAwsSigV4", withAWS(httpsRule("a.example.com"), role(testRole))},
		{"replaceHeaders credentialUri", withCred(httpsRule("a.example.com"), "authorization", "Bearer ", "s", "k")},
		{"replaceHeaders sandboxJwt", withHeaders(httpsRule("a.example.com"), jwt("authorization", "https://a.example.com", 900))},
		{"replaceHeaders, two headers", withHeaders(httpsRule("a.example.com"), jwt("x-caller", "https://a.example.com", 900),
			v1alpha1.ReplaceHeader{Header: "authorization", CredentialURI: k8sURI("s", "k")})},
	} {
		for _, audit := range []bool{false, true} {
			p := pol("a", tc.rule)
			if audit {
				p.Spec.EnforcementMode = v1alpha1.EnforcementModeAudit
			}
			c := Compile([]*v1alpha1.EgressPolicy{p})
			mustAccept(t, c)
			for _, m := range []string{"TRACE", "trace", "CONNECT", "Connect"} {
				d := c.DecideRequest(req(tls("a.example.com", 443), m, "/"))
				if d.Credential != nil || d.Reason != ReasonNoMatchingRoute || (audit && !d.WouldDeny) || (!audit && d.Verdict != Deny) {
					t.Errorf("%s audit=%v %s: %+v", tc.name, audit, m, d)
				}
			}
			if d := c.DecideRequest(req(tls("a.example.com", 443), "GET", "/")); d.Verdict != Inspect || d.Credential == nil {
				t.Errorf("%s audit=%v GET: %+v", tc.name, audit, d)
			}
		}
	}
	plain := Compile([]*v1alpha1.EgressPolicy{pol("a", httpsRule("a.example.com"))})
	if d := plain.DecideRequest(req(tls("a.example.com", 443), "TRACE", "/")); d.Verdict != Inspect {
		t.Errorf("TRACE without a credential: %+v", d)
	}
}
