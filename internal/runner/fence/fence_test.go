package fence

import "testing"

func TestNetNSNameAndPath(t *testing.T) {
	name, err := NetNSName("bfd9c4fb-3b40-49c5-bca6-7c992bdcf8b1")
	if err != nil {
		t.Fatalf("NetNSName: %v", err)
	}
	if name != "bx-bfd9c4fb-3b40-49c5-bca6-7c992bdcf8b1" {
		t.Fatalf("got %q, want bx-bfd9c4fb-3b40-49c5-bca6-7c992bdcf8b1", name)
	}
	p, err := NetNSPath("gate1")
	if err != nil || p != "/run/netns/bx-gate1" {
		t.Fatalf("NetNSPath = (%q, %v)", p, err)
	}
	for _, bad := range []string{"", "../bad", "a/b", "bad_id"} {
		if _, err := NetNSName(bad); err == nil {
			t.Errorf("NetNSName(%q) succeeded, want error", bad)
		}
	}
}
