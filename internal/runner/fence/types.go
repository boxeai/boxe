package fence

import (
	"fmt"
	"path/filepath"
)

const (
	// GuestIP is the constant IPv4 address every Firecracker Guest uses on eth0
	// inside its isolated per-VM host netns (allows identical snapshots across
	// N clones without Guest IP rebinding).
	GuestIP = "10.200.0.2"
	// GatewayIP is the host-side Terminator IPv4 address on tap0 inside each
	// VM's netns.
	GatewayIP = "10.200.0.1"
	// GuestMAC is the constant MAC address every Firecracker Guest uses on eth0.
	GuestMAC = "02:fc:00:00:00:02"
	// GatewayMAC is the constant MAC address of host tap0 inside every VM netns.
	GatewayMAC = "02:fc:00:00:00:01"
	// TapName is the tap device name inside each VM's netns.
	TapName = "tap0"
	// GatewayPort is the TCP port the host Terminator listens on inside the netns.
	GatewayPort = 8443
	// DNSPort is the UDP/TCP DNS port the host Terminator listens on inside the netns.
	DNSPort = 53
	// NetNSRunDir is the standard Linux named network namespace directory.
	NetNSRunDir = "/run/netns"
)

// NetNSName returns the deterministic host netns name for a Sandbox VM ID.
func NetNSName(vmID string) (string, error) {
	if vmID == "" || len(vmID) > 64 {
		return "", fmt.Errorf("invalid vmID %q", vmID)
	}
	for _, r := range vmID {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-') {
			return "", fmt.Errorf("invalid vmID %q: disallowed character %q", vmID, r)
		}
	}
	short := vmID
	if len(short) > 16 {
		short = short[:16]
	}
	return "bx-" + short, nil
}

// NetNSPath returns the full path under /var/run/netns for vmID.
func NetNSPath(vmID string) (string, error) {
	name, err := NetNSName(vmID)
	if err != nil {
		return "", err
	}
	return filepath.Join(NetNSRunDir, name), nil
}

// Info describes a provisioned per-VM fenced network namespace.
type Info struct {
	NetNSName string
	NetNSPath string
	TapName   string
	TapMAC    string
	GuestIP   string
	GatewayIP string
	GuestMAC  string
}
