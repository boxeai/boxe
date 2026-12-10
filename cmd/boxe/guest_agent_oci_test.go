package main

import (
	"encoding/json"
	"testing"

	"github.com/boxeai/boxe/internal/runner/guestproto"
)

func TestBuildOCISpecSecurityLevels(t *testing.T) {
	t.Run("NonRoot defaults to 1000:1000 with empty caps and noNewPrivileges", func(t *testing.T) {
		b, err := buildOCISpec(guestproto.StartRequest{
			Command:       []string{"/bin/sh", "-c", "sleep 10"},
			SecurityLevel: "NonRoot",
		}, "/run/boxe/bundle/rootfs")
		if err != nil {
			t.Fatalf("buildOCISpec: %v", err)
		}
		var doc map[string]any
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatal(err)
		}
		proc := doc["process"].(map[string]any)
		if !proc["noNewPrivileges"].(bool) {
			t.Fatal("expected noNewPrivileges=true for NonRoot")
		}
		user := proc["user"].(map[string]any)
		if user["uid"].(float64) != 1000 || user["gid"].(float64) != 1000 {
			t.Fatalf("got user %v, want 1000:1000", user)
		}
		caps := proc["capabilities"].(map[string]any)["bounding"].([]any)
		if len(caps) != 0 {
			t.Fatalf("expected 0 bounding caps for NonRoot, got %v", caps)
		}
	})

	t.Run("Root adds requested capabilities", func(t *testing.T) {
		b, err := buildOCISpec(guestproto.StartRequest{
			Command:         []string{"/bin/sh"},
			SecurityLevel:   "Root",
			AddCapabilities: []string{"NET_ADMIN"},
		}, "/run/boxe/bundle/rootfs")
		if err != nil {
			t.Fatalf("buildOCISpec: %v", err)
		}
		if !containsString(string(b), "CAP_NET_ADMIN") {
			t.Fatal("expected CAP_NET_ADMIN in Root spec")
		}
	})

	t.Run("Privileged mounts rw cgroup and allows devices", func(t *testing.T) {
		b, err := buildOCISpec(guestproto.StartRequest{
			Command:       []string{"/bin/sh"},
			SecurityLevel: "Privileged",
		}, "/run/boxe/bundle/rootfs")
		if err != nil {
			t.Fatalf("buildOCISpec: %v", err)
		}
		if !containsString(string(b), "/sys/fs/cgroup") || !containsString(string(b), "CAP_SYS_ADMIN") {
			t.Fatal("expected cgroup mount and CAP_SYS_ADMIN in Privileged spec")
		}
	})
}

func containsString(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexString(s, sub) >= 0)
}

func indexString(s, sub string) int {
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
