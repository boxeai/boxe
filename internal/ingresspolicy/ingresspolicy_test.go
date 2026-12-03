package ingresspolicy

import (
	"os"
	"slices"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/samueltorres/boxe/api/v1alpha1"
)

const (
	ns        = "research"
	runnerID  = "spiffe://boxe.local/ns/ci/sa/runner"
	issuer    = "https://login.example.com"
	aliceUser = "oidc:alice"
)

func pol(name string, sel map[string]string, rules ...v1alpha1.IngressRule) *v1alpha1.IngressPolicy {
	return &v1alpha1.IngressPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec:       v1alpha1.IngressPolicySpec{SandboxSelector: v1alpha1.SandboxLabelSelector{MatchLabels: sel}, Rules: rules},
	}
}

func rule(ports []v1alpha1.Port, from ...v1alpha1.CallerSelector) v1alpha1.IngressRule {
	return v1alpha1.IngressRule{Ports: ports, From: from}
}

func ports(p ...v1alpha1.Port) []v1alpha1.Port { return p }

func creator() v1alpha1.CallerSelector {
	return v1alpha1.CallerSelector{Creator: &v1alpha1.CreatorSelector{}}
}

func groups(g ...v1alpha1.Group) v1alpha1.CallerSelector { return v1alpha1.CallerSelector{Groups: g} }

func emails(e ...v1alpha1.Email) v1alpha1.CallerSelector { return v1alpha1.CallerSelector{Emails: e} }

func spiffeIDs(ids ...v1alpha1.ComponentSPIFFEID) v1alpha1.CallerSelector {
	return v1alpha1.CallerSelector{SPIFFEIDs: ids}
}

func sandboxes(l map[string]string) v1alpha1.CallerSelector {
	return v1alpha1.CallerSelector{Sandboxes: &v1alpha1.SandboxLabelSelector{MatchLabels: l}}
}

func coding() map[string]string { return map[string]string{"boxe.dev/profile": "coding"} }

// architecture is the IngressPolicy example of docs/dev/architecture.md section
// 10, with its labels spelled boxe.dev/.
func architecture() *v1alpha1.IngressPolicy {
	return pol("coding-agent", coding(),
		rule(ports(8080), creator(), groups("research-team"), sandboxes(coding())),
		rule(ports(9000), spiffeIDs(runnerID)),
	)
}

func target() Target {
	return Target{Namespace: ns, Name: "b", UID: "uid-b", Labels: coding(), Creator: aliceUser}
}

func person(username, email string, verified bool, groups ...string) Caller {
	return Caller{Person: &Person{Issuer: issuer, Subject: "sub-" + username, Username: username, Email: email, EmailVerified: verified, Groups: groups}}
}

func service(id string) Caller { return Caller{Service: &Service{SPIFFEID: id}} }

func sandbox(namespace, name string, l map[string]string) Caller {
	return Caller{Sandbox: &SandboxCaller{
		SPIFFEID: "spiffe://boxe.local/ns/" + namespace + "/sandbox/" + name, Namespace: namespace,
		SandboxName: name + "-x1", SandboxUID: "uid-" + name, PodUID: "pod-" + name, Labels: l,
	}}
}

type decideCase struct {
	name     string
	policies []*v1alpha1.IngressPolicy
	target   Target
	port     uint16
	caller   Caller
	allowed  bool
	reason   Reason
	// rule is the deciding RuleRef's String(), checked when set.
	rule string
}

func runDecide(t *testing.T, cases []decideCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Decide(Input{Policies: tc.policies, Target: tc.target, Port: tc.port, Caller: tc.caller})
			if got.Allowed != tc.allowed || got.Reason != tc.reason {
				t.Fatalf("Decide = allowed %v / %s (rule %v), want %v / %s", got.Allowed, got.Reason, got.Rule, tc.allowed, tc.reason)
			}
			if got.Allowed != (got.Rule != nil) {
				t.Fatalf("allowed %v with rule %v", got.Allowed, got.Rule)
			}
			if tc.rule != "" && (got.Rule == nil || got.Rule.String() != tc.rule) {
				t.Fatalf("deciding rule = %v, want %q", got.Rule, tc.rule)
			}
			// Order of policies never changes the outcome.
			rev := slices.Clone(tc.policies)
			slices.Reverse(rev)
			if again := Decide(Input{Policies: rev, Target: tc.target, Port: tc.port, Caller: tc.caller}); again.Allowed != got.Allowed || again.Reason != got.Reason || again.Rule.stringOrNil() != got.Rule.stringOrNil() {
				t.Fatalf("reversed policies gave %+v, want %+v", again, got)
			}
		})
	}
}

func (r *RuleRef) stringOrNil() string {
	if r == nil {
		return "<nil>"
	}
	return r.String()
}

func TestDefaultDeny(t *testing.T) {
	alice := person(aliceUser, "alice@example.com", true, "research-team")
	runDecide(t, []decideCase{
		{name: "no policies at all", target: target(), port: 8080, caller: alice, reason: ReasonNoPolicy},
		{name: "policy selects other Sandboxes", policies: []*v1alpha1.IngressPolicy{pol("other", map[string]string{"boxe.dev/profile": "review"}, rule(ports(8080), creator()))},
			target: target(), port: 8080, caller: alice, reason: ReasonNoPolicy},
		{name: "policy in another namespace", policies: []*v1alpha1.IngressPolicy{func() *v1alpha1.IngressPolicy { p := architecture(); p.Namespace = "elsewhere"; return p }()},
			target: target(), port: 8080, caller: alice, reason: ReasonNoPolicy},
		{name: "unlisted port", policies: []*v1alpha1.IngressPolicy{architecture()}, target: target(), port: 8081, caller: alice, reason: ReasonNoMatchingRule},
		{name: "listed port, other rule's Caller", policies: []*v1alpha1.IngressPolicy{architecture()}, target: target(), port: 9000, caller: alice, reason: ReasonNoMatchingRule},
		{name: "target labels without boxe.dev/ prefix are not seen", policies: []*v1alpha1.IngressPolicy{pol("p", coding(), rule(ports(80), creator()))},
			target: Target{Namespace: ns, Name: "b", Labels: map[string]string{"profile": "coding"}, Creator: aliceUser}, port: 80, caller: alice, reason: ReasonNoPolicy},
		{name: "nil policy entries are ignored", policies: []*v1alpha1.IngressPolicy{nil}, target: target(), port: 8080, caller: alice, reason: ReasonNoPolicy},
		{name: "empty selector selects every Sandbox", policies: []*v1alpha1.IngressPolicy{pol("all", nil, rule(ports(8080), creator()))},
			target: Target{Namespace: ns, Name: "c", Creator: aliceUser}, port: 8080, caller: alice, allowed: true, reason: ReasonAllowed},
	})
}

func TestUnionAcrossPolicies(t *testing.T) {
	a := pol("a", coding(), rule(ports(8080), groups("team-a")))
	b := pol("b", coding(), rule(ports(8080), groups("team-b")), rule(ports(9090), creator()))
	c := pol("c", nil, rule(ports(7070), spiffeIDs(runnerID)))
	all := []*v1alpha1.IngressPolicy{a, b, c}
	runDecide(t, []decideCase{
		{name: "first policy allows", policies: all, target: target(), port: 8080, caller: person("u", "", false, "team-a"), allowed: true, reason: ReasonAllowed, rule: "research/a rules[0].from[0].groups port 8080"},
		{name: "second policy allows", policies: all, target: target(), port: 8080, caller: person("u", "", false, "team-b"), allowed: true, reason: ReasonAllowed, rule: "research/b rules[0].from[0].groups port 8080"},
		{name: "port only in second policy", policies: all, target: target(), port: 9090, caller: person(aliceUser, "", false), allowed: true, reason: ReasonAllowed, rule: "research/b rules[1].from[0].creator port 9090"},
		{name: "port only in empty-selector policy", policies: all, target: target(), port: 7070, caller: service(runnerID), allowed: true, reason: ReasonAllowed, rule: "research/c rules[0].from[0].spiffeIDs port 7070"},
		{name: "both groups, deciding rule is the first by name", policies: all, target: target(), port: 8080, caller: person("u", "", false, "team-b", "team-a"), allowed: true, reason: ReasonAllowed, rule: "research/a rules[0].from[0].groups port 8080"},
		{name: "no policy allows this pair", policies: all, target: target(), port: 9090, caller: person("u", "", false, "team-a"), reason: ReasonNoMatchingRule},
		{name: "a group from one policy does not reach another's port", policies: all, target: target(), port: 7070, caller: person("u", "", false, "team-a"), reason: ReasonNoMatchingRule},
		{name: "invalid policy allows nothing, valid one still does", policies: []*v1alpha1.IngressPolicy{pol("bad", coding(), rule(ports(8080))), a}, target: target(), port: 8080,
			caller: person("u", "", false, "team-a"), allowed: true, reason: ReasonAllowed, rule: "research/a rules[0].from[0].groups port 8080"},
		{name: "invalid policy that would have allowed", policies: []*v1alpha1.IngressPolicy{pol("bad", coding(), rule(ports(8080), groups("team-a"), v1alpha1.CallerSelector{})), b}, target: target(), port: 8080,
			caller: person("u", "", false, "team-a"), reason: ReasonPolicyInvalid},
		{name: "invalid policy with a bad selector key", policies: []*v1alpha1.IngressPolicy{pol("bad", map[string]string{"app": "x"}, rule(ports(8080), groups("team-a")))}, target: target(), port: 8080,
			caller: person("u", "", false, "team-a"), reason: ReasonPolicyInvalid},
	})
}

func TestPersonCaller(t *testing.T) {
	ps := []*v1alpha1.IngressPolicy{pol("p", coding(),
		rule(ports(80), groups("research-team", "ops")),
		rule(ports(81), emails("alice@example.com")),
		rule(ports(82), creator()),
	)}
	runDecide(t, []decideCase{
		{name: "in a listed group", policies: ps, target: target(), port: 80, caller: person("u", "", false, "x", "ops"), allowed: true, reason: ReasonAllowed, rule: "research/p rules[0].from[0].groups port 80"},
		{name: "in no listed group", policies: ps, target: target(), port: 80, caller: person("u", "", false, "Research-Team", "research"), reason: ReasonNoMatchingRule},
		{name: "no groups", policies: ps, target: target(), port: 80, caller: person("u", "", false), reason: ReasonNoMatchingRule},
		{name: "verified listed email", policies: ps, target: target(), port: 81, caller: person("u", "alice@example.com", true), allowed: true, reason: ReasonAllowed, rule: "research/p rules[1].from[0].emails port 81"},
		{name: "unverified listed email", policies: ps, target: target(), port: 81, caller: person("u", "alice@example.com", false), reason: ReasonNoMatchingRule},
		{name: "email differs in case", policies: ps, target: target(), port: 81, caller: person("u", "Alice@example.com", true), reason: ReasonNoMatchingRule},
		{name: "email on another port", policies: ps, target: target(), port: 80, caller: person("u", "alice@example.com", true), reason: ReasonNoMatchingRule},
		{name: "group name as email does not match", policies: ps, target: target(), port: 81, caller: person("u", "", true, "alice@example.com"), reason: ReasonNoMatchingRule},
		{name: "person with no subject", policies: ps, target: target(), port: 80, caller: Caller{Person: &Person{Issuer: issuer, Groups: []string{"ops"}}}, reason: ReasonInvalidInput},
		{name: "person with no issuer", policies: ps, target: target(), port: 80, caller: Caller{Person: &Person{Subject: "s", Groups: []string{"ops"}}}, reason: ReasonInvalidInput},
	})
}

func TestServiceCaller(t *testing.T) {
	ps := []*v1alpha1.IngressPolicy{architecture()}
	runDecide(t, []decideCase{
		{name: "listed SPIFFE ID", policies: ps, target: target(), port: 9000, caller: service(runnerID), allowed: true, reason: ReasonAllowed, rule: "research/coding-agent rules[1].from[0].spiffeIDs port 9000"},
		{name: "listed SPIFFE ID on another port", policies: ps, target: target(), port: 8080, caller: service(runnerID), reason: ReasonNoMatchingRule},
		{name: "other service account", policies: ps, target: target(), port: 9000, caller: service("spiffe://boxe.local/ns/ci/sa/other"), reason: ReasonNoMatchingRule},
		{name: "other trust domain", policies: ps, target: target(), port: 9000, caller: service("spiffe://evil.local/ns/ci/sa/runner"), reason: ReasonNoMatchingRule},
		{name: "service is never the creator", policies: ps, target: Target{Namespace: ns, Name: "b", Labels: coding(), Creator: "system:serviceaccount:ci:runner"}, port: 8080, caller: service(runnerID), reason: ReasonNoMatchingRule},
		{name: "malformed SPIFFE ID", policies: ps, target: target(), port: 9000, caller: service("spiffe://boxe.local/ns/ci/sa/runner/"), reason: ReasonInvalidInput},
		{name: "not a SPIFFE ID", policies: ps, target: target(), port: 9000, caller: service("runner"), reason: ReasonInvalidInput},
	})
}

func TestSandboxCaller(t *testing.T) {
	ps := []*v1alpha1.IngressPolicy{architecture()}
	sameNsSPIFFE := pol("by-id", coding(), rule(ports(8080), spiffeIDs("spiffe://boxe.local/ns/research/sa/a")))
	runDecide(t, []decideCase{
		{name: "same namespace, matching labels", policies: ps, target: target(), port: 8080, caller: sandbox(ns, "a", coding()), allowed: true, reason: ReasonAllowed, rule: "research/coding-agent rules[0].from[2].sandboxes port 8080"},
		{name: "same namespace, other labels", policies: ps, target: target(), port: 8080, caller: sandbox(ns, "a", map[string]string{"boxe.dev/profile": "review"}), reason: ReasonNoMatchingRule},
		{name: "same namespace, no labels", policies: ps, target: target(), port: 8080, caller: sandbox(ns, "a", nil), reason: ReasonNoMatchingRule},
		{name: "same namespace, matching value under a non-boxe.dev key", policies: ps, target: target(), port: 8080, caller: sandbox(ns, "a", map[string]string{"profile": "coding", "sandbox.users.io/profile": "coding"}), reason: ReasonNoMatchingRule},
		{name: "other namespace, matching labels", policies: ps, target: target(), port: 8080, caller: sandbox("elsewhere", "a", coding()), reason: ReasonNoMatchingRule},
		{name: "other namespace, empty sandboxes selector", policies: []*v1alpha1.IngressPolicy{pol("any", nil, rule(ports(8080), sandboxes(nil)))}, target: target(), port: 8080, caller: sandbox("elsewhere", "a", coding()), reason: ReasonNoMatchingRule},
		{name: "same namespace, empty sandboxes selector", policies: []*v1alpha1.IngressPolicy{pol("any", nil, rule(ports(8080), sandboxes(nil)))}, target: target(), port: 8080, caller: sandbox(ns, "a", nil), allowed: true, reason: ReasonAllowed},
		{name: "a Sandbox is not matched by spiffeIDs", policies: []*v1alpha1.IngressPolicy{sameNsSPIFFE}, target: target(), port: 8080,
			caller: Caller{Sandbox: &SandboxCaller{SPIFFEID: "spiffe://boxe.local/ns/research/sandbox/a", Namespace: ns, SandboxUID: "u", Labels: coding()}}, reason: ReasonNoMatchingRule},
		{name: "a Sandbox is never the creator", policies: []*v1alpha1.IngressPolicy{pol("c", coding(), rule(ports(8080), creator()))}, target: Target{Namespace: ns, Name: "b", Labels: coding(), Creator: "spiffe://boxe.local/ns/research/sandbox/a"},
			port: 8080, caller: sandbox(ns, "a", coding()), reason: ReasonNoMatchingRule},
		{name: "a Sandbox is not in a group", policies: []*v1alpha1.IngressPolicy{pol("g", coding(), rule(ports(8080), groups("research")))}, target: target(), port: 8080, caller: sandbox(ns, "research", coding()), reason: ReasonNoMatchingRule},
		{name: "direct Sandbox in the namespace", policies: ps, target: target(), port: 8080,
			caller: Caller{Sandbox: &SandboxCaller{SPIFFEID: "spiffe://boxe.local/ns/research/direct/a", Namespace: ns, SandboxUID: "u", Labels: coding()}}, allowed: true, reason: ReasonAllowed},
		{name: "namespace claimed but SPIFFE ID names another", policies: ps, target: target(), port: 8080,
			caller: Caller{Sandbox: &SandboxCaller{SPIFFEID: "spiffe://boxe.local/ns/elsewhere/sandbox/a", Namespace: ns, SandboxUID: "u", Labels: coding()}}, reason: ReasonInvalidInput},
		{name: "SPIFFE ID is a component, not a Sandbox", policies: ps, target: target(), port: 8080,
			caller: Caller{Sandbox: &SandboxCaller{SPIFFEID: "spiffe://boxe.local/ns/research/sa/a", Namespace: ns, SandboxUID: "u", Labels: coding()}}, reason: ReasonInvalidInput},
		{name: "no Sandbox UID", policies: ps, target: target(), port: 8080,
			caller: Caller{Sandbox: &SandboxCaller{SPIFFEID: "spiffe://boxe.local/ns/research/sandbox/a", Namespace: ns, Labels: coding()}}, reason: ReasonInvalidInput},
	})
}

func TestCreator(t *testing.T) {
	ps := []*v1alpha1.IngressPolicy{pol("c", coding(), rule(ports(8080), creator()))}
	runDecide(t, []decideCase{
		{name: "the stamped creator", policies: ps, target: target(), port: 8080, caller: person(aliceUser, "", false), allowed: true, reason: ReasonAllowed, rule: "research/c rules[0].from[0].creator port 8080"},
		{name: "another Person", policies: ps, target: target(), port: 8080, caller: person("oidc:bob", "", false), reason: ReasonNoMatchingRule},
		{name: "subject equal to the stamp does not count", policies: ps, target: target(), port: 8080,
			caller: Caller{Person: &Person{Issuer: issuer, Subject: aliceUser, Username: "oidc:bob"}}, reason: ReasonNoMatchingRule},
		{name: "email equal to the stamp does not count", policies: ps, target: Target{Namespace: ns, Name: "b", Labels: coding(), Creator: "alice@example.com"}, port: 8080,
			caller: person("oidc:bob", "alice@example.com", true), reason: ReasonNoMatchingRule},
		{name: "the creator of another Sandbox", policies: ps, target: Target{Namespace: ns, Name: "b", Labels: coding(), Creator: "oidc:bob"}, port: 8080, caller: person(aliceUser, "", false), reason: ReasonNoMatchingRule},
		{name: "no stamp matches nobody", policies: ps, target: Target{Namespace: ns, Name: "b", Labels: coding()}, port: 8080, caller: person(aliceUser, "", false), reason: ReasonNoMatchingRule},
		{name: "no stamp and no username", policies: ps, target: Target{Namespace: ns, Name: "b", Labels: coding()}, port: 8080, caller: person("", "", false), reason: ReasonNoMatchingRule},
		{name: "case differs", policies: ps, target: target(), port: 8080, caller: person("OIDC:Alice", "", false), reason: ReasonNoMatchingRule},
	})
}

func TestInvalidInput(t *testing.T) {
	ps := []*v1alpha1.IngressPolicy{architecture()}
	alice := person(aliceUser, "", false, "research-team")
	runDecide(t, []decideCase{
		{name: "port zero", policies: ps, target: target(), port: 0, caller: alice, reason: ReasonInvalidInput},
		{name: "no target namespace", policies: ps, target: Target{Name: "b", Labels: coding()}, port: 8080, caller: alice, reason: ReasonInvalidInput},
		{name: "no target name", policies: ps, target: Target{Namespace: ns, Labels: coding()}, port: 8080, caller: alice, reason: ReasonInvalidInput},
		{name: "no Caller", policies: ps, target: target(), port: 8080, reason: ReasonInvalidInput},
		{name: "two Caller kinds", policies: ps, target: target(), port: 8080, caller: Caller{Person: alice.Person, Service: &Service{SPIFFEID: runnerID}}, reason: ReasonInvalidInput},
	})
}

func TestValidate(t *testing.T) {
	ok := func(r ...v1alpha1.IngressRule) *v1alpha1.IngressPolicy { return pol("p", coding(), r...) }
	for _, tc := range []struct {
		name string
		p    *v1alpha1.IngressPolicy
		err  string
	}{
		{"architecture", architecture(), ""},
		{"nil", nil, "nil policy"},
		{"no rules", ok(), "spec.rules: no rules"},
		{"no ports", ok(rule(nil, creator())), "spec.rules[0].ports"},
		{"port zero", ok(rule(ports(0), creator())), "spec.rules[0].ports: 0"},
		{"port too large", ok(rule(ports(65536), creator())), "spec.rules[0].ports: 65536"},
		{"no from", ok(rule(ports(80))), "spec.rules[0].from: no entries"},
		{"empty from entry", ok(rule(ports(80), v1alpha1.CallerSelector{})), "0 kinds set"},
		{"two kinds", ok(rule(ports(80), v1alpha1.CallerSelector{Creator: &v1alpha1.CreatorSelector{}, Groups: []v1alpha1.Group{"g"}})), "2 kinds set"},
		{"empty groups", ok(rule(ports(80), v1alpha1.CallerSelector{Groups: []v1alpha1.Group{}})), "groups: empty"},
		{"empty group", ok(rule(ports(80), groups(""))), "invalid group"},
		{"bad email", ok(rule(ports(80), emails("alice"))), "invalid email"},
		{"empty emails", ok(rule(ports(80), v1alpha1.CallerSelector{Emails: []v1alpha1.Email{}})), "emails: empty"},
		{"sandbox SPIFFE ID in spiffeIDs", ok(rule(ports(80), spiffeIDs("spiffe://boxe.local/ns/research/sandbox/a"))), "invalid component SPIFFE ID"},
		{"empty spiffeIDs", ok(rule(ports(80), v1alpha1.CallerSelector{SPIFFEIDs: []v1alpha1.ComponentSPIFFEID{}})), "spiffeIDs: empty"},
		{"selector on another prefix", pol("p", map[string]string{"sandbox.users.io/x": "y"}, rule(ports(80), creator())), "spec.sandboxSelector"},
		{"selector on a lookalike prefix", pol("p", map[string]string{"x.boxe.dev/p": "y"}, rule(ports(80), creator())), "spec.sandboxSelector"},
		{"sandboxes on another prefix", ok(rule(ports(80), sandboxes(map[string]string{"app": "x"}))), "sandboxes: key"},
		{"bad label value", ok(rule(ports(80), sandboxes(map[string]string{"boxe.dev/p": "a b"}))), "sandboxes"},
		{"unknown operator", ok(rule(ports(80), v1alpha1.CallerSelector{Sandboxes: &v1alpha1.SandboxLabelSelector{MatchExpressions: []v1alpha1.SandboxSelectorRequirement{{Key: "boxe.dev/p", Operator: "Gt", Values: []string{"1"}}}}})), "sandboxes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := Validate(tc.p)
			if tc.err == "" && err != nil {
				t.Fatalf("Validate: %v", err)
			}
			if tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)) {
				t.Fatalf("Validate = %v, want error containing %q", err, tc.err)
			}
		})
	}
}

// TestSelectorExpressions covers set-based selectors, including NotIn and
// DoesNotExist, which must still see only boxe.dev/ labels.
func TestSelectorExpressions(t *testing.T) {
	req := func(key string, op metav1.LabelSelectorOperator, values ...string) v1alpha1.SandboxSelectorRequirement {
		return v1alpha1.SandboxSelectorRequirement{Key: key, Operator: op, Values: values}
	}
	exprPol := func(r ...v1alpha1.SandboxSelectorRequirement) *v1alpha1.IngressPolicy {
		return pol("e", nil, rule(ports(80), v1alpha1.CallerSelector{Sandboxes: &v1alpha1.SandboxLabelSelector{MatchExpressions: r}}))
	}
	runDecide(t, []decideCase{
		{name: "In", policies: []*v1alpha1.IngressPolicy{exprPol(req("boxe.dev/profile", metav1.LabelSelectorOpIn, "coding", "review"))}, target: target(), port: 80, caller: sandbox(ns, "a", coding()), allowed: true, reason: ReasonAllowed},
		{name: "NotIn", policies: []*v1alpha1.IngressPolicy{exprPol(req("boxe.dev/profile", metav1.LabelSelectorOpNotIn, "coding"))}, target: target(), port: 80, caller: sandbox(ns, "a", coding()), reason: ReasonNoMatchingRule},
		{name: "Exists", policies: []*v1alpha1.IngressPolicy{exprPol(req("boxe.dev/profile", metav1.LabelSelectorOpExists))}, target: target(), port: 80, caller: sandbox(ns, "a", coding()), allowed: true, reason: ReasonAllowed},
		{name: "DoesNotExist ignores non-boxe.dev labels", policies: []*v1alpha1.IngressPolicy{exprPol(req("boxe.dev/tier", metav1.LabelSelectorOpDoesNotExist))}, target: target(), port: 80,
			caller: sandbox(ns, "a", map[string]string{"tier": "x"}), allowed: true, reason: ReasonAllowed},
		{name: "DoesNotExist on a non-boxe.dev key is invalid, not a match", policies: []*v1alpha1.IngressPolicy{exprPol(req("tier", metav1.LabelSelectorOpDoesNotExist))}, target: target(), port: 80,
			caller: sandbox(ns, "a", nil), reason: ReasonPolicyInvalid},
	})
}

// TestCRDPatterns holds the engine's validation patterns to the generated
// CRD.
func TestCRDPatterns(t *testing.T) {
	b, err := os.ReadFile("../../deploy/charts/boxe/crds/boxe.samueltorres.github.io_ingresspolicies.yaml")
	if err != nil {
		t.Fatal(err)
	}
	crd := string(b)
	for _, want := range []string{
		"pattern: " + crdComponentSPIFFEID,
		"pattern: " + crdEmail,
		"pattern: " + crdSelectorKey,
		"k.matches('" + crdSelectorKey + "')",
	} {
		if !strings.Contains(crd, want) {
			t.Errorf("generated CRD lacks %q; run make generate or update the engine", want)
		}
	}
}
