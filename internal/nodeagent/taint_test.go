package nodeagent

import (
	"context"
	"errors"
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/samueltorres/boxe/internal/enforce"
)

// fakeTaint records its calls in a log shared with the table, so tests can
// check the order of taint changes and transactions.
type fakeTaint struct {
	present bool
	log     *[]string
	fail    error
}

func (f *fakeTaint) Present(context.Context) (bool, error) { return f.present, f.fail }
func (f *fakeTaint) Add(context.Context) error {
	if f.fail != nil {
		return f.fail
	}
	if !f.present {
		*f.log = append(*f.log, "taint")
	}
	f.present = true
	return nil
}
func (f *fakeTaint) Remove(context.Context) error {
	if f.fail != nil {
		return f.fail
	}
	if f.present {
		*f.log = append(*f.log, "untaint")
	}
	f.present = false
	return nil
}

// loggedTable is a fakeTable whose transactions go into the shared log.
type loggedTable struct {
	*fakeTable
	log *[]string
}

func (l loggedTable) Apply(cur enforce.Current, to enforce.Elements) error {
	err := l.fakeTable.Apply(cur, to)
	if err == nil {
		*l.log = append(*l.log, "apply")
	} else {
		*l.log = append(*l.log, "apply failed")
	}
	return err
}

func (l loggedTable) Delete() error {
	*l.log = append(*l.log, "delete")
	return l.fakeTable.Delete()
}

func taintRig(present bool) (*rig, *fakeTaint, *[]string) {
	w := newWorld()
	w.sandbox("team", "a", "a", "10.244.1.10", "vetha", 10)
	var log []string
	table := &fakeTable{}
	g := newRig(w, table)
	g.Table = loggedTable{table, &log}
	ft := &fakeTaint{present: present, log: &log}
	g.Taint = ft
	return g, ft, &log
}

func TestFreshNodeUntaintedAfterFirstApplyAndCheck(t *testing.T) {
	g, ft, log := taintRig(true)
	g.health.results = []error{nil, nil}
	mustReconcile(t, g)
	if ft.present {
		t.Fatal("taint still present after a healthy first apply")
	}
	// The table was missing, so the taint is (re)asserted first; it is
	// removed only after the transaction and its health check.
	if want := []string{"apply", "untaint"}; !slices.Equal(*log, want) {
		t.Fatalf("calls %v, want %v", *log, want)
	}
}

func TestFailedFirstInstallKeepsTheTaint(t *testing.T) {
	t.Run("connectivity lost, rolled back", func(t *testing.T) {
		g, ft, log := taintRig(true)
		g.health.results = []error{nil, errors.New("API server unreachable")}
		if _, err := g.Reconcile(context.Background()); !errors.Is(err, ErrRolledBack) {
			t.Fatalf("err = %v", err)
		}
		if !ft.present {
			t.Fatal("taint removed after a failed first install")
		}
		if want := []string{"apply", "delete"}; !slices.Equal(*log, want) {
			t.Fatalf("calls %v, want %v", *log, want)
		}
		// Held off: still tainted.
		if _, err := g.Reconcile(context.Background()); err == nil || !ft.present {
			t.Fatalf("held reconcile: err=%v tainted=%v", err, ft.present)
		}
	})
	t.Run("transaction refused", func(t *testing.T) {
		g, ft, _ := taintRig(true)
		g.table.fail = errors.New("netlink: EPERM")
		if _, err := g.Reconcile(context.Background()); err == nil {
			t.Fatal("no error")
		}
		if !ft.present {
			t.Fatal("taint removed after a refused first install")
		}
	})
	t.Run("node unhealthy throughout", func(t *testing.T) {
		g, ft, _ := taintRig(true)
		down := errors.New("down")
		g.health.results = []error{down, down}
		mustReconcile(t, g) // applied without the guard
		if !ft.present {
			t.Fatal("taint removed without a passing health check")
		}
		// Once the node is healthy, the next reconcile removes it.
		g.health.results = []error{nil}
		mustReconcile(t, g)
		if ft.present {
			t.Fatal("taint kept after the node recovered")
		}
	})
}

func TestTableDeletedOnARunningNode(t *testing.T) {
	g, ft, log := taintRig(false)
	mustReconcile(t, g)
	*log = nil

	// Someone deletes the table: the taint goes back on before the rebuild,
	// and comes off after it.
	g.table.cur = enforce.Current{}
	mustReconcile(t, g)
	if want := []string{"taint", "apply", "untaint"}; !slices.Equal(*log, want) {
		t.Fatalf("calls %v, want %v", *log, want)
	}
	if ft.present || len(g.table.state().Sandboxes) != 1 {
		t.Fatalf("tainted=%v state %s", ft.present, sandboxesOf(g.table.state()))
	}

	// A table of the wrong shape is treated the same way.
	*log = nil
	g.table.cur.Current = false
	mustReconcile(t, g)
	if want := []string{"taint", "apply", "untaint"}; !slices.Equal(*log, want) {
		t.Fatalf("wrong shape: calls %v, want %v", *log, want)
	}
}

func TestTaintReappliedWhileEnforcing(t *testing.T) {
	g, ft, log := taintRig(false)
	mustReconcile(t, g)
	*log = nil
	ft.present = true
	// The rule set is in place: no transaction, but a health check before
	// the taint comes off.
	g.health.results = []error{errors.New("down")}
	mustReconcile(t, g)
	if !ft.present {
		t.Fatal("taint removed while the health check fails")
	}
	mustReconcile(t, g)
	if ft.present || !slices.Equal(*log, []string{"untaint"}) {
		t.Fatalf("tainted=%v calls %v", ft.present, *log)
	}
}

func TestTaintFailureDoesNotBlockEnforcement(t *testing.T) {
	g, ft, _ := taintRig(true)
	ft.fail = errors.New("API server unreachable")
	mustReconcile(t, g)
	if !g.table.cur.Exists || len(g.table.state().Sandboxes) != 1 {
		t.Fatal("rule set not applied when the API server is unreachable")
	}
}

func TestRestartRecoversPortsAcrossAShapeChange(t *testing.T) {
	// A table whose chains are of an older version keeps its elements; the
	// rebuild keeps each registration's ports.
	w := newWorld()
	w.sandbox("team", "a", "a", "10.244.1.10", "vetha", 10)
	table := &fakeTable{}
	mustReconcile(t, newRig(w, table))
	before := sandboxesOf(table.state())
	table.cur.Current = false

	g := newRig(w, table)
	g.Ports = NewAllocator(PortRange{Min: 20000, Max: 20099}, nil)
	// Another pod known first would take 20000/20001 if a's were not recovered.
	w.sandbox("team", "0first", "0first", "10.244.1.9", "veth0", 9)
	w.src.pods = append(w.src.pods[len(w.src.pods)-1:], w.src.pods[:len(w.src.pods)-1]...)
	if res := mustReconcile(t, g); !res.Changed {
		t.Fatal("table of the wrong shape not rebuilt")
	}
	if got := sandboxesOf(table.state()); got != "veth0=0first@10.244.1.9:20002/20003 "+before {
		t.Fatalf("after rebuild %q, before %q", got, before)
	}
}

func TestNodeTaint(t *testing.T) {
	cs := fake.NewClientset(&corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "boxe-worker", ResourceVersion: "1"},
		Spec: corev1.NodeSpec{Taints: []corev1.Taint{
			{Key: "boxe.dev/sandbox-node", Value: "true", Effect: corev1.TaintEffectNoSchedule},
			NotEnforcingTaint,
		}},
	}, &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "other", ResourceVersion: "1"},
		Spec: corev1.NodeSpec{Taints: []corev1.Taint{NotEnforcingTaint}}})
	nt := &NodeTaint{Client: cs, Node: "boxe-worker"}
	ctx := context.Background()
	if p, err := nt.Present(ctx); err != nil || !p {
		t.Fatalf("present=%v err=%v", p, err)
	}
	if err := nt.Remove(ctx); err != nil {
		t.Fatal(err)
	}
	n, _ := cs.CoreV1().Nodes().Get(ctx, "boxe-worker", metav1.GetOptions{})
	if len(n.Spec.Taints) != 1 || n.Spec.Taints[0].Key != "boxe.dev/sandbox-node" {
		t.Fatalf("taints after remove: %+v", n.Spec.Taints)
	}
	if err := nt.Add(ctx); err != nil {
		t.Fatal(err)
	}
	if p, _ := nt.Present(ctx); !p {
		t.Fatal("not present after add")
	}
	// Only its own node is ever touched.
	for _, a := range cs.Actions() {
		if a.GetVerb() == "patch" || a.GetVerb() == "get" {
			if name := a.(interface{ GetName() string }).GetName(); name != "boxe-worker" {
				t.Fatalf("%s on node %q", a.GetVerb(), name)
			}
		}
	}
	o, _ := cs.CoreV1().Nodes().Get(ctx, "other", metav1.GetOptions{})
	if len(o.Spec.Taints) != 1 {
		t.Fatalf("other node changed: %+v", o.Spec.Taints)
	}
}
