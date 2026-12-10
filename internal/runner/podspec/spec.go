// Package podspec defines the controller-rendered VM specification stored in
// Anchor Pod annotations (boxe.ai/vm-spec) and consumed by boxe-runner.
// Pure package: zero I/O so internal/sandboxrender can import it cleanly.
package podspec

import (
	"encoding/json"
	"fmt"
)

const (
	// AnnotationVMSpec is the Anchor Pod annotation holding the JSON-encoded
	// VMSpec rendered by boxe-controller.
	AnnotationVMSpec = "boxe.ai/vm-spec"

	// VolumeRunnerSock is the emptyDir volume name on every Anchor Pod where
	// boxe-runner binds guest.sock.
	VolumeRunnerSock = "runner-sock"

	// AnchorSockDir and AnchorSockPath are the mount directory and socket path
	// inside the Anchor Pod container.
	AnchorSockDir  = "/var/run/boxe-runner"
	AnchorSockPath = AnchorSockDir + "/guest.sock"

	// AnchorUID and AnchorGID are the non-root user/group of distroless
	// /boxe anchor containers.
	AnchorUID = 65532
	AnchorGID = 65532

	// MaxAnnotationBytes caps the serialized VMSpec safely below Kubernetes's
	// 256 KiB total Pod annotation limit.
	MaxAnnotationBytes = 200 * 1024
)

// VMSpec is the resolved microVM configuration for one Sandbox Anchor Pod.
type VMSpec struct {
	Image           string   `json:"image"`
	Command         []string `json:"command,omitempty"`
	Args            []string `json:"args,omitempty"`
	Env             []string `json:"env,omitempty"`
	VCPUs           int      `json:"vcpus"`
	MemoryMiB       int      `json:"memory_mib"`
	SecurityLevel   string   `json:"security_level"` // NonRoot | Root | Privileged
	RunAsUser       int64    `json:"run_as_user"`
	RunAsGroup      int64    `json:"run_as_group"`
	AddCapabilities []string `json:"add_capabilities,omitempty"`
	DiskMountPath   string   `json:"disk_mount_path,omitempty"`
	DiskSizeBytes   int64    `json:"disk_size_bytes,omitempty"`
	ReadyCommand    []string `json:"ready_command,omitempty"`
	FromSnapshot    string   `json:"from_snapshot,omitempty"`
	Paused          bool     `json:"paused,omitempty"`
	Hostname        string   `json:"hostname,omitempty"`
}

// Marshal serializes s to JSON, refusing specs larger than MaxAnnotationBytes.
func (s VMSpec) Marshal() (string, error) {
	b, err := json.Marshal(s)
	if err != nil {
		return "", fmt.Errorf("marshal vm-spec: %w", err)
	}
	if len(b) > MaxAnnotationBytes {
		return "", fmt.Errorf("rendered vm-spec is %d bytes, exceeding %d byte limit", len(b), MaxAnnotationBytes)
	}
	return string(b), nil
}

// Unmarshal parses a JSON-encoded VMSpec annotation.
func Unmarshal(raw string) (VMSpec, error) {
	var s VMSpec
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		return VMSpec{}, fmt.Errorf("decode vm-spec: %w", err)
	}
	if s.Image == "" && s.FromSnapshot == "" {
		return VMSpec{}, fmt.Errorf("vm-spec requires image or from_snapshot")
	}
	if s.VCPUs <= 0 || s.MemoryMiB <= 0 {
		return VMSpec{}, fmt.Errorf("vm-spec requires positive vcpus and memory_mib")
	}
	return s, nil
}
