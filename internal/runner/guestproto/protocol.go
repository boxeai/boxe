package guestproto

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const (
	// DefaultAnchorSockPath is the Unix socket path inside the Anchor Pod's
	// emptyDir volume where boxe-runner binds the Sandbox's guest.sock.
	DefaultAnchorSockPath = "/run/boxe-anchor/guest.sock"

	// GuestAgentPort is the AF_VSOCK port boxe-guest-agent listens on inside
	// every Firecracker microVM.
	GuestAgentPort = 5000

	// ExecUpgradeHeader is the HTTP/1.1 Upgrade protocol token for interactive
	// bidirectional exec streams over guest.sock and AF_VSOCK.
	ExecUpgradeHeader = "boxe-exec-v1"
)

// StartRequest is sent by boxe-runner over AF_VSOCK to boxe-guest-agent once
// the microVM boots, describing the OCI workload to start via runc.
type StartRequest struct {
	Command         []string `json:"command"`
	Env             []string `json:"env,omitempty"`
	WorkingDir      string   `json:"working_dir,omitempty"`
	SecurityLevel   string   `json:"security_level"` // NonRoot | Root | Privileged
	RunAsUser       int64    `json:"run_as_user"`
	RunAsGroup      int64    `json:"run_as_group"`
	AddCapabilities []string `json:"add_capabilities,omitempty"`
	DiskMountPath   string   `json:"disk_mount_path,omitempty"`
	ReadyCommand    []string `json:"ready_command,omitempty"`
	CABundlePEM     string   `json:"ca_bundle_pem,omitempty"`
	Hostname        string   `json:"hostname,omitempty"`
}

// ReadyStatus is returned by GET /ready on guest.sock and boxe-guest-agent.
type ReadyStatus struct {
	Ready    bool   `json:"ready"`
	Exited   bool   `json:"exited"`
	ExitCode int    `json:"exit_code,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

// FixupRequest is sent by boxe-runner over AF_VSOCK to POST /fixup after a
// snapshot restore, snapshot branch, or in-place resume to reseed kernel
// entropy, step CLOCK_REALTIME, rotate boot_id/machine-id/hostname, and flush
// eth0 neighbor state before egress traffic resumes.
type FixupRequest struct {
	EntropySeed []byte `json:"entropy_seed,omitempty"`
	BootID      string `json:"boot_id,omitempty"`
	MachineID   string `json:"machine_id,omitempty"`
	Hostname    string `json:"hostname,omitempty"`
	UnixNano    int64  `json:"unix_nano,omitempty"`
	CABundlePEM string `json:"ca_bundle_pem,omitempty"`
}

// ExecStart is the first JSON line sent by a client after upgrading POST /exec.
type ExecStart struct {
	Command []string `json:"command"`
	TTY     bool     `json:"tty,omitempty"`
	Cols    uint16   `json:"cols,omitempty"`
	Rows    uint16   `json:"rows,omitempty"`
}

// ExecFrame is a single JSON-line message multiplexed over an upgraded /exec
// stream in either direction.
type ExecFrame struct {
	Type     string `json:"type"` // stdin | stdout | stderr | resize | eof | exit | error
	DataB64  string `json:"data,omitempty"`
	Cols     uint16 `json:"cols,omitempty"`
	Rows     uint16 `json:"rows,omitempty"`
	ExitCode int    `json:"exit_code,omitempty"`
	Message  string `json:"message,omitempty"`
}

// WriteFrame encodes and writes one newline-delimited JSON ExecFrame.
func WriteFrame(w io.Writer, f ExecFrame) error {
	b, err := json.Marshal(f)
	if err != nil {
		return fmt.Errorf("marshal exec frame: %w", err)
	}
	b = append(b, '\n')
	_, err = w.Write(b)
	return err
}

// MaxFrameBytes caps a single newline-delimited JSON ExecFrame read from a
// Guest or Anchor Pod stream to prevent unbounded heap growth / OOM.
const MaxFrameBytes = 1 << 20 // 1 MiB

// ReadFrame reads one bounded newline-delimited JSON ExecFrame from br.
func ReadFrame(br *bufio.Reader) (ExecFrame, error) {
	line, err := ReadBoundedLine(br, MaxFrameBytes)
	if err != nil {
		return ExecFrame{}, err
	}
	var f ExecFrame
	if err := json.Unmarshal(line, &f); err != nil {
		return ExecFrame{}, fmt.Errorf("decode exec frame: %w", err)
	}
	return f, nil
}

// ReadBoundedLine reads bytes up to and including '\n' from br, failing closed
// if more than maxBytes are read before '\n'.
func ReadBoundedLine(br *bufio.Reader, maxBytes int) ([]byte, error) {
	var out []byte
	for {
		frag, err := br.ReadSlice('\n')
		out = append(out, frag...)
		if len(out) > maxBytes {
			return nil, fmt.Errorf("line exceeds %d bytes", maxBytes)
		}
		if err == nil {
			return out, nil
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return nil, err
		}
	}
}

// DataFrame builds a stdin/stdout/stderr ExecFrame carrying raw bytes.
func DataFrame(kind string, data []byte) ExecFrame {
	return ExecFrame{
		Type:    kind,
		DataB64: base64.StdEncoding.EncodeToString(data),
	}
}

// DecodeData decodes DataB64 from a stdin/stdout/stderr ExecFrame.
func (f ExecFrame) DecodeData() ([]byte, error) {
	if f.DataB64 == "" {
		return nil, nil
	}
	return base64.StdEncoding.DecodeString(f.DataB64)
}
