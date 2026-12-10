package firecracker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// Client talks to one Firecracker microVM's REST API over its Unix domain
// socket.
type Client struct {
	sockPath string
	http     *http.Client
}

// NewClient constructs a Firecracker API client bound to sockPath.
func NewClient(sockPath string) *Client {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sockPath)
		},
	}
	return &Client{
		sockPath: sockPath,
		http:     &http.Client{Transport: tr, Timeout: 30 * time.Second},
	}
}

// WaitReady polls until sockPath exists and Firecracker responds to GET /.
func (c *Client) WaitReady(ctx context.Context) error {
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	var lastErr error
	for {
		if _, err := os.Stat(c.sockPath); err == nil {
			if _, err := c.GetInstanceInfo(ctx); err == nil {
				return nil
			} else {
				lastErr = err
			}
		} else {
			lastErr = err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("firecracker API socket %s not ready: %w (last: %w)", c.sockPath, ctx.Err(), lastErr)
		case <-ticker.C:
		}
	}
}

// InstanceInfo is the response from Firecracker GET /.
type InstanceInfo struct {
	ID         string `json:"id"`
	State      string `json:"state"`
	VMMVersion string `json:"vmm_version"`
	AppName    string `json:"app_name"`
}

// GetInstanceInfo queries GET / on the Firecracker API socket.
func (c *Client) GetInstanceInfo(ctx context.Context) (InstanceInfo, error) {
	var info InstanceInfo
	if err := c.do(ctx, http.MethodGet, "/", nil, &info); err != nil {
		return InstanceInfo{}, err
	}
	return info, nil
}

// BootSource configures the Guest kernel and boot command line.
type BootSource struct {
	KernelImagePath string `json:"kernel_image_path"`
	BootArgs        string `json:"boot_args,omitempty"`
}

// PutBootSource calls PUT /boot-source.
func (c *Client) PutBootSource(ctx context.Context, src BootSource) error {
	return c.do(ctx, http.MethodPut, "/boot-source", src, nil)
}

// MachineConfig configures vCPU count and Guest RAM size.
type MachineConfig struct {
	VCPUCount  int  `json:"vcpu_count"`
	MemSizeMiB int  `json:"mem_size_mib"`
	SMT        bool `json:"smt"`
}

// PutMachineConfig calls PUT /machine-config.
func (c *Client) PutMachineConfig(ctx context.Context, cfg MachineConfig) error {
	return c.do(ctx, http.MethodPut, "/machine-config", cfg, nil)
}

// Drive configures one virtio-block drive.
type Drive struct {
	DriveID      string `json:"drive_id"`
	PathOnHost   string `json:"path_on_host"`
	IsRootDevice bool   `json:"is_root_device"`
	IsReadOnly   bool   `json:"is_read_only"`
}

// PutDrive calls PUT /drives/<drive_id>.
func (c *Client) PutDrive(ctx context.Context, drv Drive) error {
	return c.do(ctx, http.MethodPut, "/drives/"+drv.DriveID, drv, nil)
}

// VsockConfig configures Firecracker's hybrid virtio-vsock device.
type VsockConfig struct {
	GuestCID uint32 `json:"guest_cid"`
	UDSPath  string `json:"uds_path"`
}

// PutVsock calls PUT /vsock.
func (c *Client) PutVsock(ctx context.Context, cfg VsockConfig) error {
	return c.do(ctx, http.MethodPut, "/vsock", cfg, nil)
}

// NetworkInterface configures one virtio-net tap device.
type NetworkInterface struct {
	IfaceID     string `json:"iface_id"`
	GuestMAC    string `json:"guest_mac,omitempty"`
	HostDevName string `json:"host_dev_name"`
}

// PutNetworkInterface calls PUT /network-interfaces/<iface_id>.
func (c *Client) PutNetworkInterface(ctx context.Context, ni NetworkInterface) error {
	return c.do(ctx, http.MethodPut, "/network-interfaces/"+ni.IfaceID, ni, nil)
}

// StartInstance calls PUT /actions with InstanceStart.
func (c *Client) StartInstance(ctx context.Context) error {
	return c.do(ctx, http.MethodPut, "/actions", map[string]string{"action_type": "InstanceStart"}, nil)
}

// PatchVMState calls PATCH /vm with state "Paused" or "Resumed".
func (c *Client) PatchVMState(ctx context.Context, state string) error {
	return c.do(ctx, http.MethodPatch, "/vm", map[string]string{"state": state}, nil)
}

// SnapshotCreateParams configures PUT /snapshot/create.
type SnapshotCreateParams struct {
	SnapshotType string `json:"snapshot_type,omitempty"` // "Full"
	SnapshotPath string `json:"snapshot_path"`
	MemFilePath  string `json:"mem_file_path"`
}

// CreateSnapshot writes a Full snapshot (vmstate + mem_file) of a Paused VM.
func (c *Client) CreateSnapshot(ctx context.Context, p SnapshotCreateParams) error {
	if p.SnapshotType == "" {
		p.SnapshotType = "Full"
	}
	return c.do(ctx, http.MethodPut, "/snapshot/create", p, nil)
}

// MemBackend configures the memory backing for PUT /snapshot/load.
type MemBackend struct {
	BackendType string `json:"backend_type"` // "File"
	BackendPath string `json:"backend_path"`
}

// SnapshotLoadParams configures PUT /snapshot/load.
type SnapshotLoadParams struct {
	SnapshotPath string     `json:"snapshot_path"`
	MemBackend   MemBackend `json:"mem_backend"`
	ResumeVM     bool       `json:"resume_vm"`
}

// LoadSnapshot restores a VM from a Full snapshot and optionally resumes vCPUs.
func (c *Client) LoadSnapshot(ctx context.Context, p SnapshotLoadParams) error {
	return c.do(ctx, http.MethodPut, "/snapshot/load", p, nil)
}

func (c *Client) do(ctx context.Context, method, path string, body any, out any) error {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("marshal %s %s: %w", method, path, err)
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://localhost"+path, r)
	if err != nil {
		return fmt.Errorf("new request %s %s: %w", method, path, err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("firecracker %s %s: %w", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	const maxAPIBodyBytes = 4 << 20 // 4 MiB
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIBodyBytes))
	if err != nil {
		return fmt.Errorf("read firecracker %s %s response: %w", method, path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("firecracker %s %s -> HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	if out != nil && len(respBody) > 0 {
		if err := json.Unmarshal(respBody, out); err != nil {
			return fmt.Errorf("decode %s %s: %w", method, path, err)
		}
	}
	return nil
}

// DialVsock opens a stream to port inside the Guest via Firecracker's hybrid
// vsock Unix domain socket handshake ("CONNECT <port>\n" -> "OK <local>\n").
func DialVsock(ctx context.Context, udsPath string, port uint32) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", udsPath)
	if err != nil {
		return nil, fmt.Errorf("dial vsock uds %s: %w", udsPath, err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if _, err := fmt.Fprintf(conn, "CONNECT %d\n", port); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("write vsock CONNECT %d: %w", port, err)
	}
	// Read the handshake byte-by-byte (capped at 256 B) so we never over-read
	// subsequent peer bytes into a bufio.Reader buffer and never allocate unboundedly.
	const maxHandshake = 256
	var lineBuf [maxHandshake]byte
	var n int
	var b [1]byte
	for n < maxHandshake {
		rn, rerr := conn.Read(b[:])
		if rn > 0 {
			lineBuf[n] = b[0]
			n++
			if b[0] == '\n' {
				break
			}
		}
		if rerr != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("read vsock handshake: %w", rerr)
		}
	}
	line := string(lineBuf[:n])
	if !strings.HasSuffix(line, "\n") {
		_ = conn.Close()
		return nil, errors.New("vsock handshake exceeded 256 bytes")
	}
	if !strings.HasPrefix(line, "OK ") {
		_ = conn.Close()
		return nil, fmt.Errorf("vsock CONNECT %d refused: %s", port, strings.TrimSpace(line))
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}
