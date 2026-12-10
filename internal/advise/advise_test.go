package advise

import (
	"slices"
	"strings"
	"testing"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/policy"
)

func TestAdviseSynthesizesValidPolicy(t *testing.T) {
	events := []Event{
		// Allowed event should be ignored.
		{Stage: "http", Decision: "allow", Reason: "Allowed", Destination: &Destination{Host: "already-allowed.example.com", Port: 443}, Request: &Request{Method: "GET", Path: "/"}},
		// Denied HTTPS routes.
		{Stage: "http", Decision: "deny", Reason: "NoMatchingRoute", Destination: &Destination{Host: "api.anthropic.com", Port: 443, SNI: "api.anthropic.com"}, Request: &Request{Method: "POST", Path: "/v1/messages?beta=true"}},
		{Stage: "http", Decision: "deny", Reason: "NoMatchingRoute", Destination: &Destination{Host: "api.github.com", Port: 443, SNI: "api.github.com"}, Request: &Request{Method: "GET", Path: "/repos/boxeai/boxe"}},
		{Stage: "http", Decision: "allow", WouldDeny: true, Reason: "NoMatchingRoute", Destination: &Destination{Host: "api.github.com", Port: 443, SNI: "api.github.com"}, Request: &Request{Method: "GET", Path: "/repos/boxeai/boxe/pulls"}},
		// DNS-only denial for a host that also has HTTP events (should be deduplicated).
		{Stage: "dns", Decision: "deny", Reason: "NoPolicy", Destination: &Destination{Host: "api.anthropic.com."}},
		// DNS-only denial for a host that never reached HTTP.
		{Stage: "dns", Decision: "deny", Reason: "NoPolicy", Destination: &Destination{Host: "pypi.org."}},
		// Malformed / IP-literal / unsupported method / percent-encoded path events should be skipped.
		{Stage: "http", Decision: "deny", Reason: "PathNotCanonical", Destination: &Destination{Host: "evil.example.com", Port: 443}, Request: &Request{Method: "GET", Path: "/../secret"}},
		{Stage: "connection", Decision: "deny", Reason: "NoPolicy", Destination: &Destination{Host: "1.2.3.4", Port: 443}},
		{Stage: "http", Decision: "deny", Reason: "NoMatchingRoute", Destination: &Destination{Host: "dav.example.com", Port: 443, SNI: "dav.example.com"}, Request: &Request{Method: "PROPFIND", Path: "/"}},
		{Stage: "http", Decision: "deny", Reason: "NoMatchingRoute", Destination: &Destination{Host: "pct.example.com", Port: 443, SNI: "pct.example.com"}, Request: &Request{Method: "GET", Path: "/items/foo%20bar"}},
	}

	res, err := Advise(events, Options{
		Name:      "coding-advised",
		Namespace: "research",
		Selector:  map[string]string{"boxe.dev/class": "coding"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.EventsConsidered != 5 {
		t.Fatalf("EventsConsidered = %d, want 5", res.EventsConsidered)
	}
	if res.EventsSkipped != 4 {
		t.Fatalf("EventsSkipped = %d, want 4", res.EventsSkipped)
	}
	if len(res.Policy.Spec.Rules) != 3 {
		t.Fatalf("got %d rules, want 3: %+v", len(res.Policy.Spec.Rules), res.Policy.Spec.Rules)
	}

	// Verify the generated policy compiles cleanly with the gateway's compiler!
	compiled := policy.Compile([]*v1alpha1.EgressPolicy{res.Policy})
	if len(compiled.Rejections()) > 0 {
		t.Fatalf("generated policy rejected by compiler: %+v", compiled.Rejections())
	}

	// Verify the generated policy actually allows the denied requests.
	d := compiled.DecideRequest(policy.Request{
		Input:  policy.Input{Leg: policy.LegTLS, Host: "api.anthropic.com", Port: 443},
		Method: "POST", Path: "/v1/messages",
	})
	if d.Verdict != policy.Inspect {
		t.Fatalf("POST api.anthropic.com/v1/messages got %v, want Inspect", d.Verdict)
	}

	// Verify api.github.com grouped both GET paths into one route.
	ghRule := res.Policy.Spec.Rules[1].HTTPS
	if ghRule == nil || ghRule.Hosts[0] != "api.github.com" || len(ghRule.Routes) != 1 {
		t.Fatalf("unexpected github rule: %+v", res.Policy.Spec.Rules[1])
	}
	if !slices.Equal(ghRule.Routes[0].Paths, []string{"/repos/boxeai/boxe", "/repos/boxeai/boxe/pulls"}) {
		t.Fatalf("unexpected github paths: %+v", ghRule.Routes[0].Paths)
	}

	// Verify note about pypi.org DNS-only observation.
	hasNote := false
	for _, n := range res.Notes {
		if strings.Contains(n, "pypi.org") && strings.Contains(n, "dns") {
			hasNote = true
		}
	}
	if !hasNote {
		t.Fatalf("expected DNS-only note for pypi.org, got %v", res.Notes)
	}
}
