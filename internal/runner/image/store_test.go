package image

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDigestHexAndOutputSize(t *testing.T) {
	hex, err := DigestHex("sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("DigestHex: %v", err)
	}
	if len(hex) != 64 {
		t.Fatalf("len=%d, want 64", len(hex))
	}
	for _, bad := range []string{"", "md5:abc", "sha256:short", "sha256:ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ"} {
		if _, err := DigestHex(bad); err == nil {
			t.Errorf("DigestHex(%q) succeeded, want error", bad)
		}
	}

	const gib = int64(1024 * 1024 * 1024)
	if got := OutputExt4SizeBytes(10 * 1024 * 1024); got != 4*gib {
		t.Fatalf("OutputExt4SizeBytes(10MiB) = %d, want %d", got, 4*gib)
	}
	if got := OutputExt4SizeBytes(2 * gib); got != 8*gib {
		t.Fatalf("OutputExt4SizeBytes(2GiB) = %d, want %d", got, 8*gib)
	}
	if got := OutputExt4SizeBytes(20 * gib); got != 32*gib {
		t.Fatalf("OutputExt4SizeBytes(20GiB) = %d, want %d", got, 32*gib)
	}
}

func TestPackDirToTarSectorAligned(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "oci-layout"), []byte(`{"imageLayoutVersion":"1.0.0"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "in.tar")
	sz, err := packDirToTar(dir, out)
	if err != nil {
		t.Fatalf("packDirToTar: %v", err)
	}
	if sz == 0 || sz%4096 != 0 {
		t.Fatalf("packed tar size %d not non-zero 4096-byte aligned", sz)
	}
}
