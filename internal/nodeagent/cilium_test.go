package nodeagent

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/boxeai/boxe/internal/certrecord"
)

type ciliumRig struct {
	*rig
	taint   *fakeTaint
	log     *[]string
	devices []string
	fail    error
	events  []string
	evFail  error
}

func newCiliumRig() *ciliumRig {
	g, ft, log := taintRig(true)
	c := &ciliumRig{rig: g, taint: ft, log: log}
	g.CiliumDevices = func() ([]string, error) { return slices.Clone(c.devices), c.fail }
	g.Event = func(_ context.Context, reason, note string) error {
		if c.evFail != nil {
			return c.evFail
		}
		c.events = append(c.events, reason+": "+note)
		return nil
	}
	g.health.results = make([]error, 10)
	return c
}

// Cilium's devices keep the node tainted and are reported once in an Event;
// enforcement goes on unchanged; when they go, the taint comes off.
func TestCiliumDevicesKeepTheTaint(t *testing.T) {
	c := newCiliumRig()
	c.devices = []string{"cilium_host", "cilium_net"}
	mustReconcile(t, c.rig)
	if !c.taint.present {
		t.Fatal("taint removed with Cilium's devices on the node")
	}
	if !slices.Contains(*c.log, "apply") {
		t.Fatalf("rule set not applied: %v", *c.log)
	}
	if got := sandboxesOf(c.table.state()); got == "" {
		t.Fatal("Sandbox not registered: enforcement must not change")
	}
	if len(c.events) != 1 || !strings.HasPrefix(c.events[0], ReasonCiliumNotSupported+": ") ||
		!strings.Contains(c.events[0], "cilium_host,cilium_net") {
		t.Fatalf("events %q", c.events)
	}
	mustReconcile(t, c.rig)
	if len(c.events) != 1 {
		t.Fatalf("Event repeated for the same devices: %q", c.events)
	}
	c.devices = []string{"cilium_host", "cilium_net", "cilium_vxlan"}
	mustReconcile(t, c.rig)
	if len(c.events) != 2 {
		t.Fatalf("no Event for a changed set: %q", c.events)
	}
	c.devices = nil
	mustReconcile(t, c.rig)
	if c.taint.present {
		t.Fatal("taint kept after Cilium's devices went")
	}
	// Back again: tainted and reported again.
	c.devices = []string{"cilium_host"}
	mustReconcile(t, c.rig)
	if !c.taint.present || len(c.events) != 3 {
		t.Fatalf("present=%v events %q", c.taint.present, c.events)
	}
}

// The check fails closed, ignores -node-interfaces, and an Event that cannot
// be written is tried again.
func TestCiliumCheckFailsClosed(t *testing.T) {
	t.Run("lookup fails", func(t *testing.T) {
		c := newCiliumRig()
		var logs bytes.Buffer
		c.Log = slog.New(slog.NewTextHandler(&logs, nil))
		c.fail = errors.New("netlink: boom")
		for range 3 {
			mustReconcile(t, c.rig)
			if !c.taint.present {
				t.Fatal("taint removed although the check failed")
			}
		}
		if n := strings.Count(logs.String(), "looking for Cilium's devices failed"); n != 1 {
			t.Fatalf("a persistent failure logged %d times, want once:\n%s", n, logs.String())
		}
		c.fail = errors.New("netlink: other")
		mustReconcile(t, c.rig)
		if n := strings.Count(logs.String(), "looking for Cilium's devices failed"); n != 2 {
			t.Fatalf("a changed failure not logged: %d", n)
		}
		c.fail = nil
		mustReconcile(t, c.rig)
		if c.taint.present {
			t.Fatal("taint kept after the lookup worked again on a clean node")
		}
	})
	t.Run("named as node interfaces", func(t *testing.T) {
		c := newCiliumRig()
		c.NodeInterfaces = []string{"cilium_host", "cilium_net", "cilium_vxlan"}
		c.devices = []string{"cilium_host"}
		mustReconcile(t, c.rig)
		if !c.taint.present {
			t.Fatal("taint removed: -node-interfaces must not exempt Cilium's devices")
		}
	})
	t.Run("event fails", func(t *testing.T) {
		c := newCiliumRig()
		c.devices = []string{"cilium_host"}
		c.evFail = errors.New("forbidden")
		mustReconcile(t, c.rig)
		if !c.taint.present {
			t.Fatal("taint removed")
		}
		c.evFail = nil
		mustReconcile(t, c.rig)
		if len(c.events) != 1 {
			t.Fatalf("Event not tried again: %q", c.events)
		}
	})
	t.Run("clean node", func(t *testing.T) {
		c := newCiliumRig()
		mustReconcile(t, c.rig)
		if c.taint.present || len(c.events) != 0 {
			t.Fatalf("present=%v events %q", c.taint.present, c.events)
		}
	})
}

// With the install's statement that Cilium runs with legacy host routing,
// a node with Cilium's devices loses the taint only while its cilium-agent
// reports that mode, and Cilium's own veths are outside the standing drop
// and lose boxe's programs.
func TestCiliumLegacyHostRouting(t *testing.T) {
	c := newCiliumRig()
	fg := &fakeGuard{quarantined: map[string]bool{}, log: c.log}
	c.Guard = fg
	c.devices = []string{"cilium_host", "cilium_net", "cilium_vxlan"}
	mode, fail := "Legacy", error(nil)
	c.CiliumHostRouting = func() (string, error) { return mode, fail }
	mustReconcile(t, c.rig)
	if c.taint.present || len(c.events) != 0 {
		t.Fatalf("legacy host routing: present=%v events %q", c.taint.present, c.events)
	}
	if got := c.table.state().NodeInterfaces; !slices.Contains(got, "cilium_host") || !slices.Contains(got, "cilium_net") || !slices.Contains(got, "lxc_health") {
		t.Fatalf("Cilium's own veths not treated as node interfaces: %v", got)
	}
	if !slices.Contains(fg.detached, "cilium_host") || !slices.Contains(fg.detached, "lxc_health") {
		t.Fatalf("boxe's programs not detached from Cilium's veths: %v", fg.detached)
	}

	mode = "BPF"
	mustReconcile(t, c.rig)
	mustReconcile(t, c.rig)
	if !c.taint.present || len(c.events) != 1 || !strings.Contains(c.events[0], "host routing BPF") {
		t.Fatalf("BPF host routing: present=%v events %q", c.taint.present, c.events)
	}
	mode, fail = "", errors.New("dial unix: no such file")
	mustReconcile(t, c.rig)
	if !c.taint.present || len(c.events) != 2 || !strings.Contains(c.events[1], "unknown (dial unix") {
		t.Fatalf("no answer: present=%v events %q", c.taint.present, c.events)
	}
	mode, fail = "Legacy", nil
	mustReconcile(t, c.rig)
	if c.taint.present {
		t.Fatal("taint kept after cilium-agent reported legacy host routing again")
	}
	// Without the statement, the same node is refused and Cilium's veths
	// are pod interfaces like any other.
	d := newCiliumRig()
	d.devices = []string{"cilium_host"}
	mustReconcile(t, d.rig)
	if !d.taint.present || slices.Contains(d.table.state().NodeInterfaces, "cilium_host") {
		t.Fatalf("refuse mode: present=%v node interfaces %v", d.taint.present, d.table.state().NodeInterfaces)
	}
}

func TestNodeEvent(t *testing.T) {
	cs := fake.NewClientset()
	nt := &NodeTaint{Client: cs, Node: "boxe-worker"}
	if err := nt.Event(context.Background(), ReasonCiliumNotSupported, "found cilium_host"); err != nil {
		t.Fatal(err)
	}
	evs, err := cs.EventsV1().Events(metav1.NamespaceDefault).List(context.Background(), metav1.ListOptions{})
	if err != nil || len(evs.Items) != 1 {
		t.Fatalf("events %v err %v", evs, err)
	}
	ev := evs.Items[0]
	// What admission policy boxe-node-certificate-events checks.
	if ev.ReportingController != certrecord.ReportingController || ev.ReportingInstance != "boxe-worker" ||
		ev.Regarding.Kind != "Node" || ev.Regarding.Name != "boxe-worker" ||
		ev.Type != corev1.EventTypeWarning || ev.Reason != ReasonCiliumNotSupported {
		t.Fatalf("event %+v", ev)
	}
	if e2 := NodeEvent("n", "r", "x", time.Unix(1, 0)); e2.Name == NodeEvent("n", "r", "x", time.Unix(2, 0)).Name {
		t.Fatal("event names collide")
	}
	long := strings.Repeat("a", 235) + "-" + strings.Repeat("b", 17)
	if name := NodeEvent(long, "r", "x", time.Now()).Name; len(name) > 253 || !strings.HasPrefix(name, long[:235]+".") {
		t.Fatalf("event name %d chars: %s", len(name), name)
	}
}
