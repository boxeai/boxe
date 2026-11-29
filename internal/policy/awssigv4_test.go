package policy

import (
	"os"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/samueltorres/boxe/api/v1alpha1"
)

const testRole = "arn:aws:iam::123456789012:role/research-sandbox"

// withAWS sets an awsSigV4 credential on an https (or, for the negative
// cases, http) rule.
func withAWS(rule v1alpha1.EgressRule, a v1alpha1.AWSSigV4Credential) v1alpha1.EgressRule {
	c := &v1alpha1.Credential{AWSSigV4: &a}
	switch {
	case rule.HTTP != nil:
		rule.HTTP.Credential, rule.HTTP.AllowCleartextCredential = c, true
	case rule.HTTPS != nil:
		rule.HTTPS.Credential = c
	}
	return rule
}

func role(arn string) v1alpha1.AWSSigV4Credential { return v1alpha1.AWSSigV4Credential{RoleARN: arn} }

func static(name string) v1alpha1.AWSSigV4Credential {
	return v1alpha1.AWSSigV4Credential{SecretRef: &v1alpha1.SecretRef{Name: name}}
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
	if want := (Credential{Type: CredentialAWSSigV4, RoleARN: testRole}); got == nil || *got != want {
		t.Errorf("role rule: %+v, want %+v", got, want)
	}
	got = credOf(t, p, req(tls("store.example.com", 443), "GET", "/"))
	want := Credential{Type: CredentialAWSSigV4, Secret: SecretRef{Namespace: ns, Name: "minio-keys"},
		Endpoint: AWSEndpoint{Region: "us-east-1", Service: "s3"}}
	if got == nil || *got != want {
		t.Errorf("static rule: %+v, want %+v (namespace from the policy, no key)", got, want)
	}
	if got.String() != "awsSigV4 static keys from research/minio-keys (endpoint us-east-1/s3)" {
		t.Errorf("String() = %q", got.String())
	}
	// Authorization is not reserved: a header credential may write it.
	if got := credOf(t, p, req(tls("api.example.com", 443), "GET", "/")); got == nil || got.Type != CredentialHeader || got.Header != "authorization" {
		t.Errorf("header rule: %+v", got)
	}
}

func TestAWSSigV4Invalid(t *testing.T) {
	both := role(testRole)
	both.SecretRef = &v1alpha1.SecretRef{Name: "s"}
	badEP := role(testRole)
	badEP.Endpoint = &v1alpha1.AWSEndpoint{Region: "US-EAST-1", Service: "s3"}
	noSvc := role(testRole)
	noSvc.Endpoint = &v1alpha1.AWSEndpoint{Region: "us-east-1"}
	headerAndAWS := withCred(httpsRule("a.example.com"), "x-api-key", "", "s", "k")
	a := role(testRole)
	headerAndAWS.HTTPS.Credential.AWSSigV4 = &a
	cases := []struct {
		name string
		rule v1alpha1.EgressRule
		msg  string
	}{
		{"on an http rule", withAWS(httpRule("a.example.com"), role(testRole)), "https rules only"},
		{"header and awsSigV4 on one rule", headerAndAWS, "exactly one of header, awsSigV4"},
		{"neither roleArn nor secretRef", withAWS(httpsRule("a.example.com"), v1alpha1.AWSSigV4Credential{}), "exactly one of roleArn, secretRef"},
		{"both roleArn and secretRef", withAWS(httpsRule("a.example.com"), both), "exactly one of roleArn, secretRef"},
		{"not a role ARN", withAWS(httpsRule("a.example.com"), role("arn:aws:iam::123456789012:user/bob")), "roleArn"},
		{"short account", withAWS(httpsRule("a.example.com"), role("arn:aws:iam::1234:role/x")), "roleArn"},
		{"role name too long", withAWS(httpsRule("a.example.com"), role("arn:aws:iam::123456789012:role/"+strings.Repeat("r", 65))), "at most 64"},
		{"secret name", withAWS(httpsRule("a.example.com"), static("Bad_Name")), "secretRef.name"},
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
			host + ":443 is named with different credentials: credential header authorization from research/s[k] on https rule research/a rules[0], credential awsSigV4 role " + testRole + " on https rule research/b rules[0]"},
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

// TestAWSSampleCompiles: the sample policy (examples/sandbox-base) is
// accepted and gives each regional host its rule's credential.
func TestAWSSampleCompiles(t *testing.T) {
	b, err := os.ReadFile("../../examples/sandbox-base/aws-egress-policy.yaml")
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
	if got := credOf(t, c, req(tls("research-data.s3.eu-west-1.amazonaws.com", 443), "PUT", "/k")); got == nil || got.Type != CredentialAWSSigV4 || got.RoleARN == "" {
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
		{"awsSigV4", withAWS(httpsRule("a.example.com"), role(testRole))},
		{"header", withCred(httpsRule("a.example.com"), "authorization", "Bearer ", "s", "k")},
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
