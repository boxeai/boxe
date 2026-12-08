package enforce

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func sandbox(iface, uid, ip string, tp, dp uint16) Sandbox {
	return Sandbox{Interface: iface, PodUID: uid, PodIP: netip.MustParseAddr(ip), TunnelPort: tp, DNSPort: dp}
}

func TestRoundTrip(t *testing.T) {
	s := State{
		NodeInterfaces: []string{"eth1", "eth0"},
		Exempt:         []string{"veth2", "veth1"},
		Sandboxes:      []Sandbox{sandbox("vethb", "b", "10.0.0.2", 20002, 20003), sandbox("vetha", "a", "10.0.0.1", 20000, 20001)},
	}
	es := ElementsOf(s)
	if n := len(es[SetSandboxListener]); n != 4 {
		t.Fatalf("listener set has %d elements, want 4", n)
	}
	got := StateOf(es)
	s.Normalize()
	if !reflect.DeepEqual(got, s) {
		t.Fatalf("round trip\n got %+v\nwant %+v", got, s)
	}
	// Keys are laid out the way nftables concatenates: 16-byte name, then
	// each field padded to 4 bytes.
	for k := range es[SetSandboxListener] {
		if len(k) != 20 {
			t.Fatalf("listener key length %d", len(k))
		}
	}
	for k := range es[SetSandboxAddr] {
		if len(k) != 20 {
			t.Fatalf("addr key length %d", len(k))
		}
	}
}

func TestStateOfSkipsIncompleteSandboxes(t *testing.T) {
	es := ElementsOf(State{Sandboxes: []Sandbox{sandbox("vetha", "a", "10.0.0.1", 20000, 20001)}})
	delete(es[SetDNSPort], string(ifname("vetha")))
	if s := StateOf(es); len(s.Sandboxes) != 0 {
		t.Fatalf("incomplete sandbox decoded: %+v", s)
	}
}

func TestDiff(t *testing.T) {
	a := sandbox("vetha", "a", "10.0.0.1", 20000, 20001)
	from := ElementsOf(State{NodeInterfaces: []string{"eth0"}, Sandboxes: []Sandbox{a, sandbox("vethb", "b", "10.0.0.2", 20002, 20003)}})

	if d := Diff(from, from); !d.Empty() {
		t.Fatalf("diff of equal states: %+v", d)
	}

	// Same interface, new pod UID and ports (a recycled name): every
	// element for it is deleted and re-added; b is deleted.
	a2 := sandbox("vetha", "a2", "10.0.0.1", 20004, 20005)
	to := ElementsOf(State{NodeInterfaces: []string{"eth0"}, Sandboxes: []Sandbox{a2}})
	d := Diff(from, to)
	count := func(m map[string][]Element, set string) int { return len(m[set]) }
	for set, want := range map[string][2]int{
		SetSandboxSrc:      {2, 1}, // a (comment changes) and b out; a2 in
		SetTunnelPort:      {2, 1},
		SetDNSPort:         {2, 1},
		SetSandboxAddr:     {1, 0}, // a's (iface, ip) key is unchanged
		SetSandboxIP:       {1, 0}, // a's IP is unchanged
		SetSandboxListener: {4, 2},
		SetNodeIface:       {0, 0},
	} {
		if got := [2]int{count(d.Delete, set), count(d.Add, set)}; got != want {
			t.Errorf("%s: delete/add = %v, want %v", set, got, want)
		}
	}
	for _, e := range d.Add[SetSandboxSrc] {
		if e.Comment != "a2" {
			t.Errorf("added sandbox_src comment %q", e.Comment)
		}
	}
}

func TestValidate(t *testing.T) {
	ok := sandbox("vetha", "a", "10.0.0.1", 20000, 20001)
	tests := []struct {
		name string
		s    State
		err  string
	}{
		{"ok", State{NodeInterfaces: []string{"eth0"}, Exempt: []string{"veth1"}, Sandboxes: []Sandbox{ok}}, ""},
		{"node and sandbox", State{NodeInterfaces: []string{"vetha"}, Sandboxes: []Sandbox{ok}}, "both node and sandbox"},
		{"exempt and sandbox", State{Exempt: []string{"vetha"}, Sandboxes: []Sandbox{ok}}, "both exempt and sandbox"},
		{"two sandboxes on one interface", State{Sandboxes: []Sandbox{ok, sandbox("vetha", "b", "10.0.0.2", 20002, 20003)}}, "both sandbox and sandbox"},
		{"port reuse", State{Sandboxes: []Sandbox{ok, sandbox("vethb", "b", "10.0.0.2", 20001, 20003)}}, "port 20001"},
		{"zero port", State{Sandboxes: []Sandbox{sandbox("vetha", "a", "10.0.0.1", 0, 20001)}}, "zero port"},
		{"ipv6", State{Sandboxes: []Sandbox{sandbox("vetha", "a", "fd00::1", 20000, 20001)}}, "not IPv4"},
		{"no uid", State{Sandboxes: []Sandbox{sandbox("vetha", "", "10.0.0.1", 20000, 20001)}}, "no pod UID"},
		{"long name", State{Exempt: []string{"veth0123456789ab"}}, "invalid interface name"},
		{"empty name", State{NodeInterfaces: []string{""}}, "invalid interface name"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.s.Validate()
			if tt.err == "" && err != nil || tt.err != "" && (err == nil || !strings.Contains(err.Error(), tt.err)) {
				t.Fatalf("Validate = %v, want %q", err, tt.err)
			}
		})
	}
}
