package image

import (
	"fmt"
	"strings"
)

// Meta is the subset of an OCI image's config needed by boxe-guest-agent to
// launch the workload process inside the microVM.
type Meta struct {
	Digest     string   `json:"digest"`
	Entrypoint []string `json:"entrypoint,omitempty"`
	Cmd        []string `json:"cmd,omitempty"`
	Env        []string `json:"env,omitempty"`
	User       string   `json:"user,omitempty"`
	WorkingDir string   `json:"working_dir,omitempty"`
}

// Entry describes one cached ext4 workload image on the sandbox node.
type Entry struct {
	Digest   string
	Ext4Path string
	MetaPath string
	Meta     Meta
}

// DigestHex validates a "sha256:<64-hex>" digest and returns the 64-char hex
// string safe for filenames.
func DigestHex(digest string) (string, error) {
	hex, ok := strings.CutPrefix(digest, "sha256:")
	if !ok || len(hex) != 64 {
		return "", fmt.Errorf("invalid sha256 digest %q", digest)
	}
	for _, r := range hex {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return "", fmt.Errorf("invalid hex char %q in digest %q", r, digest)
		}
	}
	return hex, nil
}

// OutputExt4SizeBytes computes the sparse ext4 size for a converted OCI image
// given its compressed OCI layout tar size.
func OutputExt4SizeBytes(inputTarBytes int64) int64 {
	const (
		gib = int64(1024 * 1024 * 1024)
		min = 4 * gib
		max = 32 * gib
	)
	want := inputTarBytes * 4
	if want < min {
		return min
	}
	// Round up to whole GiB.
	want = ((want + gib - 1) / gib) * gib
	if want > max {
		return max
	}
	return want
}
