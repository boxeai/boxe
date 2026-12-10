package podspec

import (
	"strings"
	"testing"
)

func TestVMSpecRoundTripAndSizeLimit(t *testing.T) {
	in := VMSpec{
		Image:         "alpine:3.21",
		VCPUs:         2,
		MemoryMiB:     1024,
		SecurityLevel: "NonRoot",
		RunAsUser:     1000,
		RunAsGroup:    1000,
		Hostname:      "sbx-1",
	}
	raw, err := in.Marshal()
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	out, err := Unmarshal(raw)
	if err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if out.Image != in.Image || out.VCPUs != in.VCPUs || out.MemoryMiB != in.MemoryMiB {
		t.Fatalf("round-trip mismatch: got %+v, want %+v", out, in)
	}

	huge := in
	huge.Env = []string{"BIG=" + strings.Repeat("x", MaxAnnotationBytes)}
	if _, err := huge.Marshal(); err == nil {
		t.Fatal("expected oversized VMSpec to be rejected")
	}
}
