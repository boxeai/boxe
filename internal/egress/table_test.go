package egress

import (
	"math/rand/v2"
	"os"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/policy"
)

func egressPolicy(ns, name string, rules ...v1alpha1.EgressRule) *v1alpha1.EgressPolicy {
	return &v1alpha1.EgressPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec:       v1alpha1.EgressPolicySpec{Rules: rules},
	}
}

func hosts(h ...string) []v1alpha1.HostPattern {
	out := make([]v1alpha1.HostPattern, len(h))
	for i, s := range h {
		out[i] = v1alpha1.HostPattern(s)
	}
	return out
}

func httpsRule(ports []v1alpha1.Port, h ...string) v1alpha1.EgressRule {
	return v1alpha1.EgressRule{HTTPS: &v1alpha1.HTTPSRule{Hosts: hosts(h...), Ports: ports}}
}

func passRule(ports []v1alpha1.Port, h ...string) v1alpha1.EgressRule {
	return v1alpha1.EgressRule{TLSPassthrough: &v1alpha1.TLSPassthroughRule{Hosts: hosts(h...), Ports: ports}}
}

func httpRule(h ...string) v1alpha1.EgressRule {
	return v1alpha1.EgressRule{HTTP: &v1alpha1.HTTPRule{Hosts: hosts(h...)}}
}

// samplePolicy covers every slot kind: exact, wildcard, "*", two ports, a
// rejected (conflicting) pattern shadowing a wildcard allow.
func samplePolicy() *policy.Policy {
	return policy.Compile([]*v1alpha1.EgressPolicy{
		egressPolicy("team", "a",
			httpsRule(nil, "api.example.com", "*.svc.example.com"),
			passRule([]v1alpha1.Port{443, 8443}, "pinned.example.com", "*.pass.example.com"),
			httpRule("plain.example.com"),
		),
		egressPolicy("team", "b",
			passRule([]v1alpha1.Port{9443}, "*"),
			// Conflicts with "c": rejects both for x.svc.example.com:443.
			httpsRule(nil, "x.svc.example.com"),
		),
		egressPolicy("team", "c",
			passRule([]v1alpha1.Port{443}, "x.svc.example.com"),
		),
	})
}

// ingressSamplePolicy has sandboxToken rules beside "*" slots of every
// verdict, Enforce and Audit (P4.6): "*" decides no ingress name.
func ingressSamplePolicy() *policy.Policy {
	tok := func(r v1alpha1.EgressRule) v1alpha1.EgressRule {
		r.HTTPS.Credential = &v1alpha1.Credential{SandboxToken: &v1alpha1.SandboxTokenCredential{Audience: policy.DefaultIngressAudience}}
		return r
	}
	a := egressPolicy("team", "audit", tok(httpsRule(nil, "*.audit.sandboxes.internal")), passRule([]v1alpha1.Port{7443}, "*"))
	a.Spec.EnforcementMode = v1alpha1.EnforcementModeAudit
	return policy.Compile([]*v1alpha1.EgressPolicy{
		egressPolicy("team", "a",
			tok(httpsRule(nil, "8080-b.research.sandboxes.internal", "*.direct.research.sandboxes.internal")),
			httpsRule(nil, "*"),
			passRule([]v1alpha1.Port{8443}, "*"),
			tok(httpsRule([]v1alpha1.Port{8443}, "*.research.sandboxes.internal")),
		),
		a,
	})
}

// auditSamplePolicy mixes Audit and Enforce slots: Audit exact names under
// Enforce wildcards (shadowed), an Audit wildcard over an Enforce exact
// name, an Audit "*" on its own port, and an Audit passthrough beside an
// Enforce "*" (shadowed).
func auditSamplePolicy() *policy.Policy {
	a := egressPolicy("team", "audit",
		passRule([]v1alpha1.Port{443}, "a.svc.example.com", "pinned2.example.com"),
		httpsRule(nil, "*.pass.example.com", "*.audit.example.org"),
		passRule([]v1alpha1.Port{9443}, "q.example.net"),
		httpsRule([]v1alpha1.Port{7443}, "*"),
	)
	a.Spec.EnforcementMode = v1alpha1.EnforcementModeAudit
	return policy.Compile([]*v1alpha1.EgressPolicy{
		a,
		egressPolicy("team", "enforce",
			httpsRule(nil, "*.svc.example.com", "x.audit.example.org"),
			passRule([]v1alpha1.Port{443}, "q.pass.example.com"),
			passRule([]v1alpha1.Port{9443}, "*"),
			httpsRule([]v1alpha1.Port{7443}, "e.example.com"),
		),
	})
}

func TestTableMatchesDecide(t *testing.T) {
	for name, p := range map[string]*policy.Policy{"sample": samplePolicy(), "audit": auditSamplePolicy(), "ingress": ingressSamplePolicy()} {
		t.Run(name, func(t *testing.T) { tableMatchesDecide(t, p) })
	}
}

func tableMatchesDecide(t *testing.T, p *policy.Policy) {
	table := NewTable(p)
	names := []string{
		"api.example.com", "API.example.com", "api.example.com.", "a.svc.example.com", "x.svc.example.com",
		"a.b.svc.example.com", "svc.example.com", "pinned.example.com", "q.pass.example.com", "plain.example.com",
		"other.org", "1.2.3.4", "01.2.3.4", "1.2.3", "a..b", "-a.example.com", "a-.svc.example.com", "x", "123",
		"a_b.svc.example.com", "ä.svc.example.com", "a.svc.example.com\x00", "",
		"pinned2.example.com", "q.example.net", "x.audit.example.org", "y.audit.example.org", "e.example.com",
		// P4.6: the ingress domain, which "*" never matches.
		"sandboxes.internal", "x.sandboxes.internal", "8080-b.research.sandboxes.internal", "8080-c.research.sandboxes.internal",
		"8080-b.direct.research.sandboxes.internal", "8080-d.direct.research.sandboxes.internal", "a.b.c.sandboxes.internal",
		"xsandboxes.internal", "sandboxes.internal.example.com", "9000-x.audit.sandboxes.internal",
	}
	rng := rand.New(rand.NewPCG(1, 2))
	alphabet := "ab1-.X_"
	for range 3000 {
		n := rng.IntN(12)
		var b strings.Builder
		for range n {
			b.WriteByte(alphabet[rng.IntN(len(alphabet))])
		}
		names = append(names, b.String(), b.String()+".svc.example.com", b.String()+".pass.example.com", b.String()+".audit.example.org",
			b.String()+".research.sandboxes.internal", b.String()+".sandboxes.internal")
	}
	for _, port := range []uint16{443, 8443, 9443, 7443, 80, 1} {
		for _, name := range names {
			got := table.Lookup(name, port)
			d := p.Decide(policy.Input{Leg: policy.LegTLS, Host: name, Port: port})
			want := ChainDenyTLS
			switch {
			case name == "":
				want = ChainSNIMissing
			case d.Verdict == policy.Inspect:
				want = ChainMITM
			case d.Verdict == policy.Passthrough:
				want = ChainPassthrough
			}
			if got == want {
				continue
			}
			// The one direction allowed to differ: Envoy denies a name Decide
			// would normalise first (upper case, trailing dot).
			if got == ChainDenyTLS && name != strings.ToLower(strings.TrimSuffix(name, ".")) {
				continue
			}
			t.Errorf("%q:%d: table says %s, Decide says %v (%s)", name, port, got, d.Verdict, d.Reason)
		}
	}
}

func TestTableKey(t *testing.T) {
	a, b := NewTable(samplePolicy()), NewTable(samplePolicy())
	if a.Key != b.Key || !strings.HasPrefix(a.Key, "p-") || len(a.Key) != 34 {
		t.Fatalf("keys %q %q", a.Key, b.Key)
	}
	// A cleartext-only change keeps the key: the table is TLS only.
	c := NewTable(policy.Compile([]*v1alpha1.EgressPolicy{egressPolicy("team", "a", httpRule("x.example.com"))}))
	d := NewTable(policy.Compile([]*v1alpha1.EgressPolicy{egressPolicy("team", "a", httpRule("y.example.com"))}))
	if c.Key != d.Key {
		t.Fatalf("cleartext rules changed the key")
	}
	// Moving a rule changes the deciding rule index, so the key.
	e := NewTable(policy.Compile([]*v1alpha1.EgressPolicy{egressPolicy("team", "a", httpRule("x.example.com"), httpsRule(nil, "z.example.com"))}))
	f := NewTable(policy.Compile([]*v1alpha1.EgressPolicy{egressPolicy("team", "a", httpsRule(nil, "z.example.com"), httpRule("x.example.com"))}))
	if e.Key == f.Key {
		t.Fatalf("rule index not in the key")
	}
	// Switching a policy to Audit changes the key: connection events carry
	// the mode.
	g := egressPolicy("team", "a", httpsRule(nil, "z.example.com"))
	h := egressPolicy("team", "a", httpsRule(nil, "z.example.com"))
	h.Spec.EnforcementMode = v1alpha1.EnforcementModeAudit
	if NewTable(policy.Compile([]*v1alpha1.EgressPolicy{g})).Key == NewTable(policy.Compile([]*v1alpha1.EgressPolicy{h})).Key {
		t.Fatalf("mode not in the key")
	}
}

func TestBuildListener(t *testing.T) {
	empty := NewTable(policy.Compile([]*v1alpha1.EgressPolicy{egressPolicy("team", "e", httpRule("x.example.com"))}))
	wild := NewTable(policy.Compile([]*v1alpha1.EgressPolicy{egressPolicy("team", "w", passRule([]v1alpha1.Port{443}, "*.x.example.com"))}))
	for _, tables := range [][]Table{nil, {NewTable(samplePolicy())}, {NewTable(samplePolicy()), empty, wild}} {
		l, err := BuildListener(tables)
		if err != nil {
			t.Fatal(err)
		}
		if l.Name != ListenerName || len(l.FilterChains) != 7 {
			t.Fatalf("listener %s with %d chains", l.Name, len(l.FilterChains))
		}
	}
	// The chains never depend on the tables.
	a, _ := BuildListener(nil)
	b, _ := BuildListener([]Table{NewTable(samplePolicy())})
	for i := range a.FilterChains {
		if !protoEqual(a.FilterChains[i], b.FilterChains[i]) {
			t.Fatalf("chain %s differs between tables", a.FilterChains[i].Name)
		}
	}
	// BOXE_RENDER_LISTENER=<file> writes a listener for envoy --mode validate.
	if out := os.Getenv("BOXE_RENDER_LISTENER"); out != "" {
		l, _ := BuildListener([]Table{NewTable(samplePolicy()), empty, wild})
		js, err := protojson.Marshal(l)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(out, js, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func protoEqual(a, b interface{ ProtoReflect() protoreflect.Message }) bool {
	return proto.Equal(a, b)
}
