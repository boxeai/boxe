package nodeagent

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// PortQuarantine is how long a released port stays unallocated
// (docs/dev/contracts/node-listeners.md).
const PortQuarantine = 60 * time.Second

// Ports is a registration's pair of listener ports.
type Ports struct{ Tunnel, DNS uint16 }

// PortRange is an inclusive range of ports.
type PortRange struct{ Min, Max uint16 }

// DefaultPortRange is the contract's default listener range.
var DefaultPortRange = PortRange{Min: 20000, Max: 29999}

// ParsePortRange parses "MIN-MAX".
func ParsePortRange(s string) (PortRange, error) {
	lo, hi, ok := strings.Cut(s, "-")
	if !ok {
		return PortRange{}, fmt.Errorf("port range %q: want MIN-MAX", s)
	}
	a, err1 := strconv.ParseUint(lo, 10, 16)
	b, err2 := strconv.ParseUint(hi, 10, 16)
	if err1 != nil || err2 != nil || a == 0 || a+1 > b {
		return PortRange{}, fmt.Errorf("port range %q: want 0 < MIN < MAX < 65536", s)
	}
	return PortRange{Min: uint16(a), Max: uint16(b)}, nil
}

func (r PortRange) contains(p uint16) bool { return p >= r.Min && p <= r.Max }

// ErrPortsExhausted: no two free ports are left in the range.
var ErrPortsExhausted = errors.New("listener port range exhausted")

// Allocator hands out two ports per registration (keyed by pod UID), unique
// on the node and stable for the registration's life. A released port is not
// handed out again for PortQuarantine. Allocation walks the range from a
// cursor that only moves forward, so ports released shortly before a restart
// (whose quarantine the restart forgets) are not the next ones handed out.
// Not safe for concurrent use.
type Allocator struct {
	r        PortRange
	byPod    map[string]Ports
	owner    map[uint16]string
	released map[uint16]time.Time
	cursor   uint16
	now      func() time.Time
}

// NewAllocator returns an empty allocator over r.
func NewAllocator(r PortRange, now func() time.Time) *Allocator {
	if now == nil {
		now = time.Now
	}
	return &Allocator{r: r, byPod: map[string]Ports{}, owner: map[uint16]string{},
		released: map[uint16]time.Time{}, cursor: r.Min, now: now}
}

// Recover records an allocation found in the kernel after a restart. The
// cursor moves past the highest recovered port.
func (a *Allocator) Recover(podUID string, p Ports) error {
	for _, port := range []uint16{p.Tunnel, p.DNS} {
		if !a.r.contains(port) {
			return fmt.Errorf("recovered port %d outside range %d-%d", port, a.r.Min, a.r.Max)
		}
		if o, ok := a.owner[port]; ok && o != podUID {
			return fmt.Errorf("recovered port %d claimed by %s and %s", port, o, podUID)
		}
	}
	if old, ok := a.byPod[podUID]; ok && old != p {
		return fmt.Errorf("pod %s recovered with two port pairs", podUID)
	}
	a.byPod[podUID] = p
	a.owner[p.Tunnel], a.owner[p.DNS] = podUID, podUID
	for _, port := range []uint16{p.Tunnel, p.DNS} {
		if port >= a.cursor {
			a.cursor = a.next(port)
		}
	}
	return nil
}

// Get returns the pod's ports, if it has any.
func (a *Allocator) Get(podUID string) (Ports, bool) {
	p, ok := a.byPod[podUID]
	return p, ok
}

// Allocate returns the pod's ports, allocating two if it has none.
func (a *Allocator) Allocate(podUID string) (Ports, error) {
	if p, ok := a.byPod[podUID]; ok {
		return p, nil
	}
	var got []uint16
	size := int(a.r.Max-a.r.Min) + 1
	port := a.cursor
	now := a.now()
	for i := 0; i < size && len(got) < 2; i, port = i+1, a.next(port) {
		if _, used := a.owner[port]; used {
			continue
		}
		if t, ok := a.released[port]; ok {
			if now.Sub(t) < PortQuarantine {
				continue
			}
			delete(a.released, port)
		}
		got = append(got, port)
	}
	if len(got) < 2 {
		return Ports{}, ErrPortsExhausted
	}
	a.cursor = a.next(got[1])
	p := Ports{Tunnel: got[0], DNS: got[1]}
	a.byPod[podUID] = p
	a.owner[p.Tunnel], a.owner[p.DNS] = podUID, podUID
	return p, nil
}

// Release frees the pod's ports into quarantine.
func (a *Allocator) Release(podUID string) {
	p, ok := a.byPod[podUID]
	if !ok {
		return
	}
	delete(a.byPod, podUID)
	now := a.now()
	for _, port := range []uint16{p.Tunnel, p.DNS} {
		delete(a.owner, port)
		a.released[port] = now
	}
}

// Pods lists the pod UIDs holding ports.
func (a *Allocator) Pods() []string {
	out := make([]string, 0, len(a.byPod))
	for uid := range a.byPod {
		out = append(out, uid)
	}
	return out
}

func (a *Allocator) next(p uint16) uint16 {
	if p >= a.r.Max {
		return a.r.Min
	}
	return p + 1
}
