//go:build linux

package systemd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/coreos/go-systemd/v22/dbus"
	godbus "github.com/godbus/dbus/v5"
)

// Manager manages host systemd transient services over the host D-Bus system
// bus (/run/dbus/system_bus_socket).
type Manager struct {
	conn *dbus.Conn
}

// NewManager opens a connection to the host systemd D-Bus system bus.
// Distroless images may lack a /var/run -> /run symlink, so prefer
// /run/dbus/system_bus_socket when DBUS_SYSTEM_BUS_ADDRESS is unset.
func NewManager(ctx context.Context) (*Manager, error) {
	if os.Getenv("DBUS_SYSTEM_BUS_ADDRESS") == "" {
		if _, err := os.Stat("/run/dbus/system_bus_socket"); err == nil {
			_ = os.Setenv("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/run/dbus/system_bus_socket")
		}
	}
	conn, err := dbus.NewSystemConnectionContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("connect host systemd dbus: %w", err)
	}
	return &Manager{conn: conn}, nil
}

// Close closes the underlying D-Bus connection.
func (m *Manager) Close() {
	if m != nil && m.conn != nil {
		m.conn.Close()
	}
}

// StartVMService launches a jailed Firecracker VM as a host systemd transient
// service (boxe-vm-<id>.service) outside the runner container's PID and cgroup
// hierarchy so DaemonSet rollouts and runner crashes never kill live VMs.
func (m *Manager) StartVMService(ctx context.Context, spec VMUnitSpec) (string, error) {
	unitName, err := UnitName(spec.ID)
	if err != nil {
		return "", err
	}
	if spec.ExecPath == "" {
		return "", errors.New("ExecPath is required")
	}
	if spec.MemoryMaxBytes == 0 {
		return "", errors.New("MemoryMaxBytes must be > 0")
	}

	// Best-effort reset of any prior failed transient unit of the same name.
	_ = m.conn.ResetFailedUnitContext(ctx, unitName)

	argv := append([]string{spec.ExecPath}, spec.Args...)
	tasksMax := spec.TasksMax
	if tasksMax == 0 {
		tasksMax = 256
	}

	props := []dbus.Property{
		dbus.PropDescription("boxe Firecracker microVM " + spec.ID),
		dbus.PropType("simple"),
		dbus.PropExecStart(argv, false),
		dbus.PropRemainAfterExit(false),
		{Name: "KillMode", Value: godbus.MakeVariant("control-group")},
		{Name: "CPUAccounting", Value: godbus.MakeVariant(true)},
		{Name: "MemoryAccounting", Value: godbus.MakeVariant(true)},
		{Name: "TasksAccounting", Value: godbus.MakeVariant(true)},
		{Name: "MemoryMax", Value: godbus.MakeVariant(spec.MemoryMaxBytes)},
		{Name: "MemorySwapMax", Value: godbus.MakeVariant(uint64(0))},
		{Name: "TasksMax", Value: godbus.MakeVariant(tasksMax)},
		{Name: "LimitNOFILE", Value: godbus.MakeVariant(uint64(65536))},
	}
	if spec.VCPUs > 0 {
		quotaUSec := uint64(spec.VCPUs) * 1_000_000
		props = append(props, dbus.Property{
			Name:  "CPUQuotaPerSecUSec",
			Value: godbus.MakeVariant(quotaUSec),
		})
	}

	done := make(chan string, 1)
	if _, err := m.conn.StartTransientUnitContext(ctx, unitName, "replace", props, done); err != nil {
		return "", fmt.Errorf("StartTransientUnit %s: %w", unitName, err)
	}
	select {
	case res := <-done:
		if res != "done" {
			return "", fmt.Errorf("StartTransientUnit %s finished with status %q", unitName, res)
		}
	case <-ctx.Done():
		return "", fmt.Errorf("wait StartTransientUnit %s: %w", unitName, ctx.Err())
	}
	return unitName, nil
}

// StopVMService stops a host systemd transient VM service and clears failed
// state. Stopping a non-existent unit is a no-op.
func (m *Manager) StopVMService(ctx context.Context, id string) error {
	unitName, err := UnitName(id)
	if err != nil {
		return err
	}
	done := make(chan string, 1)
	if _, err := m.conn.StopUnitContext(ctx, unitName, "replace", done); err != nil {
		if isUnitNotFound(err) {
			_ = m.conn.ResetFailedUnitContext(ctx, unitName)
			return nil
		}
		return fmt.Errorf("StopUnit %s: %w", unitName, err)
	}
	select {
	case <-done:
	case <-ctx.Done():
		return fmt.Errorf("wait StopUnit %s: %w", unitName, ctx.Err())
	}
	_ = m.conn.ResetFailedUnitContext(ctx, unitName)
	return nil
}

// ListVMServices returns all active or loaded boxe-vm-*.service units on the
// host for startup re-adoption and orphan reaping.
func (m *Manager) ListVMServices(ctx context.Context) ([]VMUnitStatus, error) {
	units, err := m.conn.ListUnitsByPatternsContext(ctx, nil, []string{UnitPattern})
	if err != nil {
		return nil, fmt.Errorf("ListUnitsByPatterns %s: %w", UnitPattern, err)
	}
	out := make([]VMUnitStatus, 0, len(units))
	for _, u := range units {
		id, ok := ParseVMID(u.Name)
		if !ok {
			continue
		}
		st := VMUnitStatus{
			UnitName:    u.Name,
			VMID:        id,
			ActiveState: u.ActiveState,
			SubState:    u.SubState,
		}
		if props, err := m.conn.GetUnitTypePropertiesContext(ctx, u.Name, "Service"); err == nil {
			if pid, ok := props["MainPID"].(uint32); ok {
				st.MainPID = pid
			}
			if cg, ok := props["ControlGroup"].(string); ok {
				st.ControlGroup = cg
			}
		}
		out = append(out, st)
	}
	return out, nil
}

// UnitStatus queries the live state and MainPID of a single VM service.
func (m *Manager) UnitStatus(ctx context.Context, id string) (VMUnitStatus, error) {
	unitName, err := UnitName(id)
	if err != nil {
		return VMUnitStatus{}, err
	}
	st := VMUnitStatus{UnitName: unitName, VMID: id}
	uprops, err := m.conn.GetUnitPropertiesContext(ctx, unitName)
	if err != nil {
		return VMUnitStatus{}, fmt.Errorf("GetUnitProperties %s: %w", unitName, err)
	}
	if v, ok := uprops["ActiveState"].(string); ok {
		st.ActiveState = v
	}
	if v, ok := uprops["SubState"].(string); ok {
		st.SubState = v
	}
	sprops, err := m.conn.GetUnitTypePropertiesContext(ctx, unitName, "Service")
	if err != nil {
		return VMUnitStatus{}, fmt.Errorf("GetUnitTypeProperties %s: %w", unitName, err)
	}
	if pid, ok := sprops["MainPID"].(uint32); ok {
		st.MainPID = pid
	}
	if cg, ok := sprops["ControlGroup"].(string); ok {
		st.ControlGroup = cg
	}
	return st, nil
}

// IsUnitNotFound reports whether err indicates a systemd unit does not exist.
func IsUnitNotFound(err error) bool {
	return isUnitNotFound(err)
}

func isUnitNotFound(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "NoSuchUnit") || strings.Contains(s, "not loaded")
}
