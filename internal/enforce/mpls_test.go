package enforce

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMPLSBypass(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "mpls")
	yes := func() bool { return true }
	no := func() bool { return false }
	if got := mplsBypass(root, "veth1", yes); got != "" {
		t.Fatalf("no mpls_router: %q", got)
	}
	write := func(iface, v string) {
		t.Helper()
		p := filepath.Join(root, "conf", iface)
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "input"), []byte(v+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("veth1", "0")
	write("veth2", "1")
	for _, c := range []struct {
		iface  string
		exists func() bool
		want   string
	}{
		{"veth1", yes, ""},
		{"veth2", yes, "MPLS input enabled (net.mpls.conf.veth2.input = 1)"},
		{"veth3", yes, "MPLS input unreadable"},
		{"veth3", no, ""},
	} {
		got := mplsBypass(root, c.iface, c.exists)
		if (c.want == "") != (got == "") || !strings.HasPrefix(got, c.want) {
			t.Errorf("%s: %q, want %q", c.iface, got, c.want)
		}
	}
	// A settings directory that cannot be read is a bypass too.
	if err := os.WriteFile(filepath.Join(dir, "file"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if got := mplsBypass(filepath.Join(dir, "file", "mpls"), "veth1", yes); !strings.HasPrefix(got, "MPLS settings unreadable") {
		t.Errorf("unreadable settings: %q", got)
	}
}
