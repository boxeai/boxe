package ingress

import "testing"

func TestParseHost(t *testing.T) {
	const d = "sandboxes.internal"
	good := map[string]Host{
		"8080-alice-1.research.sandboxes.internal":        {Port: 8080, Name: "alice-1", Namespace: "research"},
		"8080-ALICE-1.Research.Sandboxes.Internal":        {Port: 8080, Name: "alice-1", Namespace: "research"},
		"1-a.b.sandboxes.internal":                        {Port: 1, Name: "a", Namespace: "b"},
		"65535-x.y.sandboxes.internal":                    {Port: 65535, Name: "x", Namespace: "y"},
		"80-80-x.y.sandboxes.internal":                    {Port: 80, Name: "80-x", Namespace: "y"},
		"8080-agent.direct.research.sandboxes.internal":   {Port: 8080, Name: "agent", Namespace: "research", Direct: true},
		"8080-agent.direct.sandboxes.internal":            {Port: 8080, Name: "agent", Namespace: "direct"},
		"8080-agent.direct.direct.sandboxes.internal":     {Port: 8080, Name: "agent", Namespace: "direct", Direct: true},
	}
	for in, want := range good {
		got, err := ParseHost(in, d)
		if err != nil || got != want {
			t.Errorf("%s: %+v %v, want %+v", in, got, err, want)
		}
	}
	bad := []string{
		"", "sandboxes.internal", ".sandboxes.internal", "research.sandboxes.internal",
		"8080-alice.research.sandboxes.internal.", "8080-alice.research.other.internal",
		"8080-alice.research.xsandboxes.internal", "08080-a.b.sandboxes.internal", "0-a.b.sandboxes.internal",
		"65536-a.b.sandboxes.internal", "-a.b.sandboxes.internal", "8080.b.sandboxes.internal",
		"8080-.b.sandboxes.internal", "8080-a-.b.sandboxes.internal", "8080-a_b.b.sandboxes.internal",
		"8080-a.b.c.sandboxes.internal", "8080-a.notdirect.b.sandboxes.internal", "8080-a.-b.sandboxes.internal",
		"8080-a.b.direct.c.sandboxes.internal", "+80-a.b.sandboxes.internal", "8080-a..sandboxes.internal",
		"8080-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.b.sandboxes.internal",
	}
	for _, in := range bad {
		if h, err := ParseHost(in, d); err == nil {
			t.Errorf("%q parsed as %+v", in, h)
		}
	}
	for _, h := range good {
		back, err := ParseHost(h.String(d), d)
		if err != nil || back != h {
			t.Errorf("round trip %+v: %+v %v", h, back, err)
		}
	}
}

func TestHostSPIFFEID(t *testing.T) {
	c := Host{Port: 8080, Name: "alice-1", Namespace: "research"}
	d := Host{Port: 8080, Name: "alice-1", Namespace: "research", Direct: true}
	if c.SPIFFEID("boxe.local") != "spiffe://boxe.local/ns/research/sandbox/alice-1" ||
		d.SPIFFEID("boxe.local") != "spiffe://boxe.local/ns/research/direct/alice-1" {
		t.Fatal(c.SPIFFEID("boxe.local"), d.SPIFFEID("boxe.local"))
	}
	if c.String("sandboxes.internal") == d.String("sandboxes.internal") {
		t.Fatal("a claim and a direct Sandbox of the same name share a hostname")
	}
}

func TestValidateDomain(t *testing.T) {
	for _, ok := range []string{"sandboxes.internal", "a.b.example.com"} {
		if err := ValidateDomain(ok); err != nil {
			t.Error(ok, err)
		}
	}
	for _, bad := range []string{"", "internal", "Sandboxes.internal", "sandboxes.internal.", "*.x.y"} {
		if ValidateDomain(bad) == nil {
			t.Error("accepted", bad)
		}
	}
}
