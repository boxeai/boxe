package systemd

import (
	"fmt"
	"strings"
)

const (
	// UnitPrefix is the systemd unit name prefix for every boxe Firecracker VM.
	UnitPrefix = "boxe-vm-"
	// UnitSuffix is the systemd unit type suffix for VM transient services.
	UnitSuffix = ".service"
	// UnitPattern matches every boxe VM transient service in systemd.
	UnitPattern = UnitPrefix + "*" + UnitSuffix
)

// UnitName returns the deterministic host systemd transient service name for a
// Sandbox VM ID (e.g. "gate1" -> "boxe-vm-gate1.service").
func UnitName(id string) (string, error) {
	if id == "" || len(id) > 64 {
		return "", fmt.Errorf("invalid VM id %q: must be 1..64 characters", id)
	}
	for _, r := range id {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
			return "", fmt.Errorf("invalid VM id %q: disallowed character %q", id, r)
		}
	}
	return UnitPrefix + id + UnitSuffix, nil
}

// ParseVMID extracts the VM ID from a boxe-vm-<id>.service unit name.
func ParseVMID(unitName string) (string, bool) {
	if !strings.HasPrefix(unitName, UnitPrefix) || !strings.HasSuffix(unitName, UnitSuffix) {
		return "", false
	}
	id := strings.TrimSuffix(strings.TrimPrefix(unitName, UnitPrefix), UnitSuffix)
	if id == "" {
		return "", false
	}
	return id, true
}

// VMUnitSpec describes a host systemd transient service for one jailed
// Firecracker microVM.
type VMUnitSpec struct {
	ID             string
	ExecPath       string
	Args           []string
	VCPUs          int
	MemoryMaxBytes uint64
	TasksMax       uint64
}

// VMUnitStatus summarizes one host systemd transient VM service.
type VMUnitStatus struct {
	UnitName     string
	VMID         string
	ActiveState  string
	SubState     string
	MainPID      uint32
	ControlGroup string
}
