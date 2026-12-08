package lint

import (
	"strings"
	"testing"

	"github.com/boxeai/boxe/internal/policyfile"
)

func run(t *testing.T, files ...string) []Finding {
	t.Helper()
	set, err := policyfile.Load(files, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	return Run(set)
}

// want is a finding that must be reported: its check, policy, a field
// prefix (or "") and substrings of its message.
type want struct {
	check  Check
	policy string
	field  string
	msg    []string
}

func find(fs []Finding, w want) bool {
	for _, f := range fs {
		if f.Code != w.check.Code || f.Severity != w.check.Severity || f.Policy != w.policy || !strings.HasPrefix(f.Field, w.field) {
			continue
		}
		ok := true
		for _, m := range w.msg {
			ok = ok && strings.Contains(f.Message, m)
		}
		if ok {
			return true
		}
	}
	return false
}

func TestRun(t *testing.T) {
	fs := run(t, "testdata/mixed.yaml", "testdata/broken.yaml", "testdata/ingress.yaml")
	wants := []want{
		// Schema, with the API server's validators: unknown fields, CEL,
		// patterns.
		{Schema, "v/broken", "spec.rulez", []string{"unknown field"}},
		{Schema, "v/broken", "spec.rules[0]", []string{"exactly one of"}},
		{Schema, "v/broken", "spec.rules[2].http", []string{"allowCleartextCredential"}},
		{Schema, "v/broken", "spec.rules[3].https.hosts[0]", []string{"IP literals"}},
		// Credential headers, with the compiler's own checks.
		{CredentialHeader, "v/broken", "spec.rules[1].https.effects.replaceHeaders[0].header", []string{"reserved"}},
		{CredentialHeader, "v/broken", "spec.rules[1].https.effects.replaceHeaders[0].prefix", []string{"control character"}},
		{Compile, "v/badselector", "spec.sandboxSelector", []string{"Near"}},
		// Conflicts by selector overlap, naming both policies,
		// across modes too.
		{Conflict, "t/team", "", []string{"t/pinned", "app=ci", "git.example.com:443"}},
		{Conflict, "t/pinned", "", []string{"t/team"}},
		{Conflict, "x/same-enforce", "", []string{"x/same-pass", "every Sandbox in x"}},
		{Conflict, "x/same-pass", "", []string{"x/same-audit"}},
		// A credential on some overlapping rules and not others.
		{CredentialMismatch, "u/keyed", "", []string{"credential on rule u/keyed rules[0].https, none on rule u/nulls rules[0].https", "NotIn", "role=bot"}},
		// Explicit nulls.
		{ExplicitNull, "u/nulls", "spec.rules[0].https.routes", []string{"routes: null"}},
		{ExplicitNull, "u/nulls", "spec.rules[1].https.routes[0].paths", []string{"paths: null"}},
		// Covered Audit rules, and what switching does.
		{AuditSwitch, "t/trial", "spec.rules[0].https", []string{"no effect in Audit; switching to Enforce changes decisions for www.example.com:443", "it narrows"}},
		// Verdict and routes unchanged, but the switch
		// starts injecting a Secret.
		{AuditSwitch, "cred/keyed-trial", "spec.rules[0].https", []string{"changes decisions for api.example.com:443", "changes the credential injected"}},
		{AuditInert, "cred/keyed-trial", "spec.rules[1].https", []string{"changes nothing for same2.example.com:443"}},
		{AuditSwitch, "x/same-audit", "spec.rules[0].https", []string{"same.example.com:443", "widens"}},
		{AuditInert, "t/trial", "spec.rules[1].https", []string{"for api.example.com:443", "unchanged"}},
		// Audit on a wildcard.
		{AuditWildcard, "t/trial", "spec.rules[1].https.hosts", []string{`"*"`}},
		{AuditWildcard, "w/cdn", "spec.rules[0].https.hosts", []string{"*.cdn.example.com"}},
		{AuditNoWouldDeny, "t/trial", "spec.rules[2].tlsPassthrough", []string{"tlsPassthrough"}},
		{AuditNoWouldDeny, "w/cdn", "spec.rules[0].https", []string{"routes omitted"}},
		// The most-specific-pattern rule.
		{SpecificShadows, "t/team", "spec.rules[0].https.hosts", []string{"api.example.com is not decided by *.example.com:443", "t/team rules[1]"}},
		{SpecificShadows, "t/team", "spec.rules[0].https.hosts", []string{"git.example.com", "t/other rules[0]", "app=x"}},
		{RoutesAddNothing, "t/team", "spec.rules[3].https.routes", []string{"t/team rules[2]"}},
		// routes: [], stronger on a wildcard.
		{EmptyRoutes.withSeverity(Error), "z/probe", "spec.rules[0].https.routes", []string{`"*.probe.example.com"`}},
		// In Audit it is the discovery recipe: one warning.
		{AuditWildcard, "t/trial", "spec.rules[1].https.hosts", []string{"host-discovery recipe"}},
		// Nulls on the selector are errors, elsewhere warnings.
		{ExplicitNull, "n1/nullsel", "spec.sandboxSelector.matchLabels", []string{"no constraint"}},
		{ExplicitNull, "n1/nullsel", "spec.sandboxSelector.matchExpressions", []string{"no constraint"}},
		{ExplicitNull.withSeverity(Warning), "n1/nullsel", "spec.rules[0].https.ports", nil},
		// An unsatisfiable selector, its own conflict
		// still reported.
		{SelectsNothing, "n2/nobody", "spec.sandboxSelector", []string{"selects no Sandbox"}},
		{Conflict, "n2/nobody", "", []string{"with itself", "x.example.com:443"}},
		{EmptyRoutes, "w/closed", "spec.rules[0].https.routes", []string{"closed.example.com"}},
		// Credentials.
		{CleartextCredential, "u/nulls", "spec.rules[2].http.effects", []string{"cleartext"}},
		{CredentialSecretGrant, "u/keyed", "spec.rules[0].https.effects.replaceHeaders[0].credentialUri", []string{"u/a", "namespace policy lets", "nothing is granted by default"}},
		{CredentialUnused, "w/closed", "spec.rules[0].https.effects", nil},
		{CredentialEveryPath, "u/keyed", "spec.rules[0].https.effects", []string{"routes are omitted"}},
		// The bundled providers' path shapes, and a provider
		// that must be registered.
		{CredentialURI, "p/uris", "spec.rules[0].https.effects.replaceHeaders[0].credentialUri", []string{"<namespace>/<secret>/<key>"}},
		{CredentialURI, "p/uris", "spec.rules[0].https.effects.replaceHeaders[1].credentialUri", []string{"serves only FetchAWSCredentials"}},
		{CredentialURI, "p/uris", "spec.rules[1].https.effects.resignAwsSigV4.credentialUri", []string{"<namespace>/<secret>"}},
		{CredentialURI, "p/uris", "spec.rules[2].https.effects.resignAwsSigV4.credentialUri", []string{"role ARN"}},
		{CredentialProvider, "p/uris", "spec.rules[0].https.effects.replaceHeaders[2].credentialUri", []string{"vault.example.com", "credential_provider_unknown"}},
		{CredentialSecretGrant, "p/uris", "spec.rules[3].https.effects.resignAwsSigV4.credentialUri", []string{"AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY", "shared"}},
		// IngressPolicies.
		{Schema, "i/broken", "spec.rules[0].from[0]", []string{"exactly one of"}},
		{Schema, "i/broken", "spec.rules[0].from[1].creater", []string{"unknown field"}},
		{ExplicitNull, "i/broad", "spec.sandboxSelector.matchLabels", []string{"no constraint"}},
		{ExplicitNull, "i/broad", "spec.rules[1].from[0].sandboxes.matchLabels", []string{"calling Sandboxes"}},
		{SelectsNothing, "i/nobody", "spec.sandboxSelector", []string{"selects no Sandbox"}},
		{SandboxesSelectNothing, "i/web", "spec.rules[1].from[3].sandboxes", []string{"admits no Sandbox"}},
		{EmailCase, "i/web", "spec.rules[0].from[3].emails[0]", []string{"alice@example.com"}},
		{EntryAddsNothing, "i/web", "spec.rules[1].from[0]", []string{"port 8080", "i/web rules[0].from[1]", "in this policy"}},
		{EntryAddsNothing, "i/web", "spec.rules[1].from[1]", []string{"i/web rules[0].from[0]"}},
		{EntryAddsNothing, "i/web", "spec.rules[1].from[2]", []string{"i/web rules[0].from[2]"}},
		{EntryAddsNothing, "i/web-narrow", "spec.rules[0].from[0]", []string{"port 8080:", "i/web rules[0].from[1]", "every Sandbox this policy selects"}},
	}
	for _, w := range wants {
		if !find(fs, w) {
			t.Errorf("missing %s %s %s %q", w.check.Code, w.policy, w.field, w.msg)
		}
	}
	codes := map[string]bool{}
	for _, f := range fs {
		codes[f.Code] = true
		if f.Policy == "t/trial" && f.Code == EmptyRoutes.Code {
			t.Errorf("the Audit discovery recipe is one audit-wildcard warning, not empty-routes: %s", f)
		}
		// pinned (app In ci) and other (app NotIn ci) cannot select one
		// Sandbox.
		if f.Code == Conflict.Code && f.Policy == "t/other" {
			t.Errorf("conflict reported for disjoint selectors: %s", f)
		}
		// Mutual cover is reported once, on the later entry; a
		// broader policy covers nothing of a narrower one.
		if f.Code == EntryAddsNothing.Code && (f.Field == "spec.rules[0].from[0]" && f.Policy == "i/web" || f.Policy == "i/broad" || strings.Contains(f.Message, "i/broad") || strings.Contains(f.Message, "3000")) {
			t.Errorf("entry reported as adding nothing wrongly: %s", f)
		}
		if f.Code == Conflict.Code && f.Policy == "u/keyed" {
			t.Errorf("a credential mismatch is reported as such, not as a plain conflict: %s", f)
		}
	}
	for _, c := range Checks {
		if !codes[c.Code] {
			t.Errorf("check %s (%s) is never exercised by testdata", c.Code, c.Name)
		}
	}
}

func TestRunClean(t *testing.T) {
	for _, f := range run(t, "../../examples/egress-policies", "../../examples/ingress-policies") {
		if f.Severity != Info {
			t.Errorf("example policy: %s", f)
		}
	}
}

// TestDiscoveryRecipe: the Audit discovery recipe passes lint by default
// and fails --fail-on warning.
func TestDiscoveryRecipe(t *testing.T) {
	fs := run(t, "testdata/discovery.yaml")
	if len(fs) != 1 || fs[0].Code != AuditWildcard.Code || fs[0].Severity != Warning {
		t.Errorf("want one %s warning, got %v", AuditWildcard.Code, fs)
	}
}
