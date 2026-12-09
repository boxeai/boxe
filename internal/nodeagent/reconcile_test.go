package nodeagent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"

	"github.com/boxeai/boxe/internal/enforce"
	"github.com/boxeai/boxe/internal/sandboxbinding"
)

// fakeTable behaves like the kernel: a transaction either applies whole or
// fails whole, and deleting a missing element fails it.
type fakeTable struct {
	cur     enforce.Current
	applies int
	fail    error
	// readErr fails Read the way enforce.Table's does after it found the
	// table: Exists and ForeignOwner kept, nothing else.
	readErr error
}

func (f *fakeTable) Read() (enforce.Current, error) {
	if f.readErr != nil {
		return enforce.Current{Exists: f.cur.Exists, ForeignOwner: f.cur.ForeignOwner}, f.readErr
	}
	return f.cur, nil
}

func (f *fakeTable) Apply(cur enforce.Current, to enforce.Elements) error {
	if f.fail != nil {
		return f.fail
	}
	if f.cur.Exists && f.cur.Current {
		d := enforce.Diff(cur.Elements, to)
		for set, es := range d.Delete {
			for _, e := range es {
				if _, ok := f.cur.Elements[set][string(e.Key)]; !ok {
					return fmt.Errorf("delete of missing element in %s", set)
				}
			}
		}
	}
	f.applies++
	f.cur = enforce.Current{Exists: true, Current: true, Elements: to}
	return nil
}

func (f *fakeTable) Delete() error { f.cur = enforce.Current{}; return nil }

func (f *fakeTable) state() enforce.State { return enforce.StateOf(f.cur.Elements) }

type fakeResolver struct{ links map[types.UID]Interface }

func (f *fakeResolver) Resolve(_ context.Context, p *corev1.Pod) (Interface, error) {
	if i, ok := f.links[p.UID]; ok {
		return i, nil
	}
	return Interface{}, errors.New("no sandbox in the CRI yet")
}

func (f *fakeResolver) Valid(i Interface) bool {
	for _, l := range f.links {
		if l == i {
			return true
		}
	}
	return false
}

type fakeHealth struct{ results []error }

func (f *fakeHealth) Check(context.Context) error {
	if len(f.results) == 0 {
		return nil
	}
	r := f.results[0]
	f.results = f.results[1:]
	return r
}

type fakeListeners struct{ log []string }

func (f *fakeListeners) Add(r Registration) {
	f.log = append(f.log, fmt.Sprintf("add %s %s %d/%d", r.PodUID(), r.Interface, r.TunnelPort, r.DNSPort))
}
func (f *fakeListeners) Remove(r Registration) {
	f.log = append(f.log, fmt.Sprintf("remove %s %s", r.PodUID(), r.Interface))
}

type fakeSource struct {
	pods      []*corev1.Pod
	sandboxes map[string]*metav1.ObjectMeta
}

func (f *fakeSource) Pods() []*corev1.Pod { return f.pods }
func (f *fakeSource) Sandbox(ns, name string) *metav1.ObjectMeta {
	return f.sandboxes[ns+"/"+name]
}

var yes = true

// world builds pods and Sandboxes for the fakes.
type world struct {
	src *fakeSource
	res *fakeResolver
}

func newWorld() *world {
	return &world{src: &fakeSource{sandboxes: map[string]*metav1.ObjectMeta{}}, res: &fakeResolver{links: map[types.UID]Interface{}}}
}

func (w *world) pod(ns, name, uid, ip, iface string, index int, mutate ...func(*corev1.Pod)) *corev1.Pod {
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, UID: types.UID(uid)},
		Spec:       corev1.PodSpec{NodeName: "boxe-worker"},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning, PodIP: ip},
	}
	for _, m := range mutate {
		m(p)
	}
	w.src.pods = append(w.src.pods, p)
	if iface != "" {
		w.res.links[p.UID] = Interface{Name: iface, Index: index}
	}
	return p
}

// sandbox makes the pod of a Sandbox claimed by a claim of its own name
// (or, with owners, a warm-pool one).
func (w *world) sandbox(ns, name, uid, ip, iface string, index int, owners ...metav1.OwnerReference) *corev1.Pod {
	sbxUID := types.UID("sbx-" + uid)
	claimUID := "claim-" + uid
	claimed := len(owners) == 0
	if claimed {
		owners = []metav1.OwnerReference{{APIVersion: "extensions.agents.x-k8s.io/v1beta1", Kind: "SandboxClaim",
			Name: name, UID: types.UID(claimUID), Controller: &yes}}
	}
	w.src.sandboxes[ns+"/"+name] = &metav1.ObjectMeta{Namespace: ns, Name: name, UID: sbxUID, OwnerReferences: owners}
	return w.pod(ns, name, uid, ip, iface, index, func(p *corev1.Pod) {
		p.OwnerReferences = []metav1.OwnerReference{{APIVersion: "agents.x-k8s.io/v1beta1", Kind: "Sandbox",
			Name: name, UID: sbxUID, Controller: &yes}}
		p.Spec.RuntimeClassName = ptr.To("kata-qemu")
		if claimed {
			p.Labels = map[string]string{sandboxbinding.LabelClaimUID: claimUID}
			p.Annotations = map[string]string{sandboxbinding.AnnotationClaimName: name}
		} else {
			p.Labels = map[string]string{sandboxbinding.LabelWarmPoolSandbox: "x"}
		}
	})
}

// orphan makes the pod of a Sandbox no claim or warm pool owns.
func (w *world) orphan(ns, name, uid, ip, iface string, index int) *corev1.Pod {
	p := w.sandbox(ns, name, uid, ip, iface, index)
	p.Labels, p.Annotations = nil, nil
	w.src.sandboxes[ns+"/"+name].OwnerReferences = nil
	return p
}

func (w *world) remove(p *corev1.Pod) {
	w.src.pods = slices.DeleteFunc(w.src.pods, func(q *corev1.Pod) bool { return q == p })
	delete(w.res.links, p.UID)
}

type rig struct {
	*Reconciler
	table  *fakeTable
	health *fakeHealth
	lis    *fakeListeners
	now    time.Time
}

func newRig(w *world, table *fakeTable) *rig {
	g := &rig{table: table, health: &fakeHealth{}, lis: &fakeListeners{}, now: time.Unix(1000, 0)}
	g.Reconciler = &Reconciler{
		Config: Config{NodeName: "boxe-worker", TrustDomain: "boxe.local",
			ExemptNamespaces: []string{"kube-system"}, SandboxRuntimeClasses: []string{"kata-qemu"}},
		Table: table, Resolver: w.res, Health: g.health, Listeners: g.lis, Source: w.src,
		Uplinks: func() ([]string, error) { return []string{"eth0"}, nil },
		Ports:   NewAllocator(PortRange{Min: 20000, Max: 20099}, func() time.Time { return g.now }),
		Log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:     func() time.Time { return g.now },
	}
	return g
}

func mustReconcile(t *testing.T, g *rig) Result {
	t.Helper()
	res, err := g.Reconcile(context.Background())
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	return res
}

func sandboxesOf(s enforce.State) string {
	var out []string
	for _, sb := range s.Sandboxes {
		out = append(out, fmt.Sprintf("%s=%s@%s:%d/%d", sb.Interface, sb.PodUID, sb.PodIP, sb.TunnelPort, sb.DNSPort))
	}
	return strings.Join(out, " ")
}

func TestClassification(t *testing.T) {
	w := newWorld()
	pool := metav1.OwnerReference{APIVersion: "extensions.agents.x-k8s.io/v1beta1", Kind: "SandboxWarmPool", Name: "p", UID: "p"}
	w.pod("kube-system", "coredns", "dns", "10.244.1.2", "vethsys", 2)
	w.pod("kube-system", "kube-proxy", "kp", "172.18.0.2", "", 0, func(p *corev1.Pod) { p.Spec.HostNetwork = true })
	w.pod("kube-system", "done", "done", "10.244.1.3", "vethdone", 3, func(p *corev1.Pod) { p.Status.Phase = corev1.PodSucceeded })
	w.sandbox("team", "claimed", "d", "10.244.1.10", "vethd", 10)
	w.sandbox("team", "warm", "warm", "10.244.1.11", "vethwarm", 11, pool)
	w.orphan("team", "orphan", "orphan", "10.244.1.16", "vethorphan", 16)
	w.pod("team", "plain", "plain", "10.244.1.12", "vethplain", 12)
	w.sandbox("team", "noip", "noip", "", "vethnoip", 13)
	w.pod("team", "elsewhere", "else", "10.244.2.9", "vethelse", 14, func(p *corev1.Pod) { p.Spec.NodeName = "boxe-worker2" })
	// A Sandbox pod in an exempt namespace is classified as a Sandbox, not exempted.
	w.sandbox("kube-system", "sbx-in-system", "sys", "10.244.1.15", "vethsyssbx", 15, pool)
	g := newRig(w, &fakeTable{})

	res := mustReconcile(t, g)
	if !res.Changed || res.Pending != 0 {
		t.Fatalf("result %+v", res)
	}
	s := g.table.state()
	if !slices.Equal(s.NodeInterfaces, []string{"eth0"}) || !slices.Equal(s.Exempt, []string{"vethsys"}) {
		t.Fatalf("node %v exempt %v", s.NodeInterfaces, s.Exempt)
	}
	if got := sandboxesOf(s); got != "vethd=d@10.244.1.10:20000/20001" {
		t.Fatalf("sandboxes %s", got)
	}
	if !slices.Equal(g.lis.log, []string{"add d vethd 20000/20001"}) {
		t.Fatalf("listeners %v", g.lis.log)
	}
	regs := g.Registrations()
	if len(regs) != 1 || regs[0].Binding.SPIFFEID != "spiffe://boxe.local/ns/team/sandbox/claimed" {
		t.Fatalf("registrations %+v", regs)
	}

	// Nothing changed: no transaction.
	if res := mustReconcile(t, g); res.Changed || g.table.applies != 1 {
		t.Fatalf("idempotence: %+v applies=%d", res, g.table.applies)
	}
}

// TestRuntimeClassNotAllowed: a claimed Sandbox pod under no
// RuntimeClass (runc) or one outside the install's set is not registered,
// so the standing drop applies and no Tunnel or certificate is asked for;
// the refusal is logged once per pod with its reason. A pod whose
// RuntimeClass is allowed is registered beside it, and with an empty set
// none is.
func TestRuntimeClassNotAllowed(t *testing.T) {
	w := newWorld()
	w.sandbox("team", "vm", "vm", "10.244.1.10", "vethvm", 10)
	w.sandbox("team", "runc", "runc", "10.244.1.11", "vethrunc", 11).Spec.RuntimeClassName = nil
	w.sandbox("team", "other", "other", "10.244.1.12", "vethother", 12).Spec.RuntimeClassName = ptr.To("gvisor")
	g := newRig(w, &fakeTable{})
	var logs strings.Builder
	g.Log = slog.New(slog.NewTextHandler(&logs, nil))

	mustReconcile(t, g)
	if got := sandboxesOf(g.table.state()); got != "vethvm=vm@10.244.1.10:20000/20001" {
		t.Fatalf("sandboxes %s, want only the VM", got)
	}
	if !slices.Equal(g.lis.log, []string{"add vm vethvm 20000/20001"}) {
		t.Fatalf("listeners %v", g.lis.log)
	}
	mustReconcile(t, g)
	for _, pod := range []string{"team/runc", "team/other"} {
		if n := strings.Count(logs.String(), "pod="+pod+" "); n != 1 {
			t.Errorf("%s: refusal logged %d times, want once:\n%s", pod, n, logs.String())
		}
	}
	if !strings.Contains(logs.String(), "reason="+ReasonRuntimeClassNotAllowed) || !strings.Contains(logs.String(), "runtimeClass=gvisor") {
		t.Errorf("log lacks the reason or the RuntimeClass:\n%s", logs.String())
	}

	w2 := newWorld()
	w2.sandbox("team", "vm", "vm", "10.244.1.10", "vethvm", 10)
	g2 := newRig(w2, &fakeTable{})
	g2.SandboxRuntimeClasses = nil
	mustReconcile(t, g2)
	if got := sandboxesOf(g2.table.state()); got != "" {
		t.Errorf("empty allowed set registered %s", got)
	}
}

// TestSystemNamespaceSandboxNotRegistered: boxe-sandbox-pod does
// not police kube-system or boxe-system, so a Sandbox pod there, even a
// well-formed Kata one, is not registered; the refusal is logged once.
// kube-system's other pods stay exempt.
func TestSystemNamespaceSandboxNotRegistered(t *testing.T) {
	w := newWorld()
	w.sandbox("team", "vm", "vm", "10.244.1.10", "vethvm", 10)
	w.sandbox("kube-system", "ks", "ks", "10.244.1.11", "vethks", 11)
	w.sandbox("boxe-system", "bs", "bs", "10.244.1.12", "vethbs", 12)
	g := newRig(w, &fakeTable{})
	var logs strings.Builder
	g.Log = slog.New(slog.NewTextHandler(&logs, nil))

	mustReconcile(t, g)
	mustReconcile(t, g)
	if got := sandboxesOf(g.table.state()); got != "vethvm=vm@10.244.1.10:20000/20001" {
		t.Fatalf("sandboxes %s, want only the Team's", got)
	}
	if !slices.Equal(g.lis.log, []string{"add vm vethvm 20000/20001"}) {
		t.Fatalf("listeners %v", g.lis.log)
	}
	for _, pod := range []string{"kube-system/ks", "boxe-system/bs"} {
		if n := strings.Count(logs.String(), "pod="+pod+" "); n != 1 {
			t.Errorf("%s: refusal logged %d times, want once:\n%s", pod, n, logs.String())
		}
	}
	if !strings.Contains(logs.String(), "reason="+ReasonSystemNamespace) {
		t.Errorf("log lacks the reason:\n%s", logs.String())
	}
}

// TestPrivilegedNeedsSafeRuntime: a privileged Sandbox pod is
// registered only when the runtime check says its handler sets
// privileged_without_host_devices; with no check configured, or a check
// that errs or says no, it is not, and the refusal is logged once.
func TestPrivilegedNeedsSafeRuntime(t *testing.T) {
	priv := func(p *corev1.Pod) {
		p.Spec.Containers = []corev1.Container{{Name: "main", SecurityContext: &corev1.SecurityContext{Privileged: ptr.To(true)}}}
	}
	for _, tc := range []struct {
		desc  string
		check func(context.Context, string) (bool, error)
		want  string
	}{
		{"no check", nil, "vethvm=vm@10.244.1.10:20000/20001"},
		{"check says no", func(context.Context, string) (bool, error) {
			return false, errors.New("privileged_without_host_devices = false")
		}, "vethvm=vm@10.244.1.10:20000/20001"},
		{"check says yes", func(_ context.Context, rc string) (bool, error) { return rc == "kata-qemu", nil }, "vethpriv=priv@10.244.1.11:20002/20003 vethvm=vm@10.244.1.10:20000/20001"},
	} {
		w := newWorld()
		w.sandbox("team", "vm", "vm", "10.244.1.10", "vethvm", 10)
		priv(w.sandbox("team", "priv", "priv", "10.244.1.11", "vethpriv", 11))
		g := newRig(w, &fakeTable{})
		g.PrivilegedSafe = tc.check
		var logs strings.Builder
		g.Log = slog.New(slog.NewTextHandler(&logs, nil))
		mustReconcile(t, g)
		mustReconcile(t, g)
		if got := sandboxesOf(g.table.state()); got != tc.want {
			t.Errorf("%s: sandboxes %s, want %s", tc.desc, got, tc.want)
		}
		n := strings.Count(logs.String(), "reason="+ReasonPrivilegedHostDevices)
		if (tc.check == nil || tc.desc == "check says no") != (n == 1) || n > 1 {
			t.Errorf("%s: refusal logged %d times:\n%s", tc.desc, n, logs.String())
		}
	}
}

func TestPendingResolution(t *testing.T) {
	w := newWorld()
	p := w.sandbox("team", "a", "a", "10.244.1.10", "", 0)
	g := newRig(w, &fakeTable{})
	if res := mustReconcile(t, g); res.Pending != 1 || len(g.table.state().Sandboxes) != 0 {
		t.Fatalf("unresolved pod registered: %+v", res)
	}
	w.res.links[p.UID] = Interface{Name: "veth1", Index: 7}
	if res := mustReconcile(t, g); res.Pending != 0 || len(g.table.state().Sandboxes) != 1 {
		t.Fatalf("resolved pod not registered: %+v", res)
	}
}

func TestDeletionAndRecycledInterface(t *testing.T) {
	w := newWorld()
	a := w.sandbox("team", "a", "a", "10.244.1.10", "vethx", 10)
	g := newRig(w, &fakeTable{})
	mustReconcile(t, g)

	// Sandbox a terminates: its registration goes, listeners first.
	now := metav1.Now()
	a.DeletionTimestamp = &now
	mustReconcile(t, g)
	if len(g.table.state().Sandboxes) != 0 {
		t.Fatalf("terminating sandbox still registered: %s", sandboxesOf(g.table.state()))
	}
	w.remove(a)

	// b gets the same interface name (a new link) and the same IP. It must
	// get a fresh registration: new pod UID in the rules, new ports (a's
	// are quarantined).
	w.sandbox("team", "b", "b", "10.244.1.10", "vethx", 11)
	mustReconcile(t, g)
	if got := sandboxesOf(g.table.state()); got != "vethx=b@10.244.1.10:20002/20003" {
		t.Fatalf("after recycle: %s", got)
	}
	want := []string{"add a vethx 20000/20001", "remove a vethx", "add b vethx 20002/20003"}
	if !slices.Equal(g.lis.log, want) {
		t.Fatalf("listeners %v, want %v", g.lis.log, want)
	}
}

func TestRecycleWithoutSeeingTheDeletion(t *testing.T) {
	// The cache still lists a while b already owns its interface name: a's
	// cached interface is no longer valid (the index changed), a cannot be
	// re-resolved, so only b is registered.
	w := newWorld()
	a := w.sandbox("team", "a", "a", "10.244.1.10", "vethx", 10)
	g := newRig(w, &fakeTable{})
	mustReconcile(t, g)
	delete(w.res.links, a.UID)
	w.sandbox("team", "b", "b", "10.244.1.11", "vethx", 11)
	res := mustReconcile(t, g)
	if got := sandboxesOf(g.table.state()); got != "vethx=b@10.244.1.11:20002/20003" || res.Pending != 1 {
		t.Fatalf("got %s pending=%d", got, res.Pending)
	}
	if !slices.Equal(g.lis.log, []string{"add a vethx 20000/20001", "remove a vethx", "add b vethx 20002/20003"}) {
		t.Fatalf("listeners %v", g.lis.log)
	}
}

func TestInterfaceClaimedTwice(t *testing.T) {
	w := newWorld()
	w.sandbox("team", "a", "a", "10.244.1.10", "vethx", 10)
	w.sandbox("team", "b", "b", "10.244.1.11", "vethx", 10)
	w.sandbox("team", "c", "c", "10.244.1.12", "eth0", 2) // resolves to the uplink
	g := newRig(w, &fakeTable{})
	mustReconcile(t, g)
	if s := g.table.state(); len(s.Sandboxes) != 0 {
		t.Fatalf("conflicting claims registered: %s", sandboxesOf(s))
	}
}

func TestRestartKeepsStateWithoutATransaction(t *testing.T) {
	w := newWorld()
	w.pod("kube-system", "coredns", "dns", "10.244.1.2", "vethsys", 2)
	w.sandbox("team", "a", "a", "10.244.1.10", "vetha", 10)
	w.sandbox("team", "b", "b", "10.244.1.11", "vethb", 11)
	table := &fakeTable{}
	g := newRig(w, table)
	mustReconcile(t, g)
	before := table.state()

	// A new process: empty allocator, empty caches, same kernel table.
	g2 := newRig(w, table)
	g2.Ports = NewAllocator(PortRange{Min: 20000, Max: 20099}, nil)
	res := mustReconcile(t, g2)
	if res.Changed || table.applies != 1 {
		t.Fatalf("restart changed the table: %+v applies=%d", res, table.applies)
	}
	if after := table.state(); sandboxesOf(after) != sandboxesOf(before) {
		t.Fatalf("restart: %s, before %s", sandboxesOf(after), sandboxesOf(before))
	}
	// Consumers get the registrations again.
	if len(g2.lis.log) != 2 {
		t.Fatalf("listeners after restart %v", g2.lis.log)
	}
	// A pod started after the restart gets ports that do not collide.
	w.sandbox("team", "c", "c", "10.244.1.12", "vethc", 12)
	mustReconcile(t, g2)
	if got := sandboxesOf(table.state()); !strings.Contains(got, "vethc=c@10.244.1.12:20004/20005") {
		t.Fatalf("after restart, new pod: %s", got)
	}
}

func TestRestartReplacesARecycledEntry(t *testing.T) {
	// While the agent was down, a's interface name went to pod b. The
	// kernel's entry names a's pod UID, so b is a new registration.
	w := newWorld()
	a := w.sandbox("team", "a", "a", "10.244.1.10", "vethx", 10)
	table := &fakeTable{}
	mustReconcile(t, newRig(w, table))
	w.remove(a)
	w.sandbox("team", "b", "b", "10.244.1.10", "vethx", 11)
	g := newRig(w, table)
	g.Ports = NewAllocator(PortRange{Min: 20000, Max: 20099}, nil)
	mustReconcile(t, g)
	if got := sandboxesOf(table.state()); got != "vethx=b@10.244.1.10:20002/20003" {
		t.Fatalf("got %s", got)
	}
}

func TestRollbackOnLostConnectivity(t *testing.T) {
	w := newWorld()
	w.sandbox("team", "a", "a", "10.244.1.10", "vetha", 10)
	table := &fakeTable{}
	g := newRig(w, table)
	mustReconcile(t, g)
	before := table.cur

	w.sandbox("team", "b", "b", "10.244.1.11", "vethb", 11)
	g.health.results = []error{nil, errors.New("API server unreachable")}
	_, err := g.Reconcile(context.Background())
	if !errors.Is(err, ErrRolledBack) {
		t.Fatalf("err = %v", err)
	}
	if enforce.Diff(table.cur.Elements, before.Elements).Empty() == false {
		t.Fatalf("not rolled back: %s", sandboxesOf(table.state()))
	}
	if slices.Contains(g.lis.log, "add b vethb 20002/20003") {
		t.Fatal("listener added for a rolled-back registration")
	}
	// Held off, then retried.
	if _, err := g.Reconcile(context.Background()); err == nil || !strings.Contains(err.Error(), "holding") {
		t.Fatalf("not held: %v", err)
	}
	g.now = g.now.Add(11 * time.Second)
	mustReconcile(t, g)
	if got := sandboxesOf(table.state()); !strings.Contains(got, "vethb=b") {
		t.Fatalf("retry did not apply: %s", got)
	}
}

func TestRollbackOfFirstInstallDeletesTheTable(t *testing.T) {
	w := newWorld()
	table := &fakeTable{}
	g := newRig(w, table)
	g.health.results = []error{nil, errors.New("unreachable")}
	if _, err := g.Reconcile(context.Background()); !errors.Is(err, ErrRolledBack) {
		t.Fatalf("err = %v", err)
	}
	if table.cur.Exists {
		t.Fatal("table left in place")
	}
}

func TestNoGuardWhenAlreadyUnhealthy(t *testing.T) {
	w := newWorld()
	table := &fakeTable{}
	g := newRig(w, table)
	g.health.results = []error{errors.New("down"), errors.New("down")}
	mustReconcile(t, g)
	if !table.cur.Exists {
		t.Fatal("not applied")
	}
}

func TestFailedTransactionChangesNothing(t *testing.T) {
	w := newWorld()
	w.sandbox("team", "a", "a", "10.244.1.10", "vetha", 10)
	table := &fakeTable{fail: errors.New("netlink: EBUSY")}
	g := newRig(w, table)
	if _, err := g.Reconcile(context.Background()); err == nil {
		t.Fatal("no error")
	}
	if len(g.lis.log) != 0 || len(g.Registrations()) != 0 {
		t.Fatalf("listeners told about an unapplied registration: %v", g.lis.log)
	}
	table.fail = nil
	mustReconcile(t, g)
	if got := sandboxesOf(table.state()); got != "vetha=a@10.244.1.10:20000/20001" {
		t.Fatalf("got %s", got)
	}
}

func TestNoUplinkNoChange(t *testing.T) {
	w := newWorld()
	table := &fakeTable{}
	g := newRig(w, table)
	g.Uplinks = func() ([]string, error) { return nil, nil }
	if _, err := g.Reconcile(context.Background()); err == nil || table.cur.Exists {
		t.Fatalf("applied without an uplink: err=%v", err)
	}
	g.NodeInterfaces = []string{"ens5"}
	mustReconcile(t, g)
	if s := table.state(); !slices.Equal(s.NodeInterfaces, []string{"ens5"}) {
		t.Fatalf("node interfaces %v", s.NodeInterfaces)
	}
}

func TestClaimTransition(t *testing.T) {
	w := newWorld()
	pool := metav1.OwnerReference{APIVersion: "extensions.agents.x-k8s.io/v1beta1", Kind: "SandboxWarmPool", Name: "p", UID: "p"}
	p := w.sandbox("team", "warm", "warm", "10.244.1.11", "vethwarm", 11, pool)
	g := newRig(w, &fakeTable{})
	mustReconcile(t, g)
	if len(g.table.state().Sandboxes) != 0 {
		t.Fatal("unclaimed registered")
	}
	// Adoption: the Sandbox's owner becomes the claim, then the pod labels follow.
	w.src.sandboxes["team/warm"].OwnerReferences = []metav1.OwnerReference{{
		APIVersion: "extensions.agents.x-k8s.io/v1beta1", Kind: "SandboxClaim", Name: "alice", UID: "c1", Controller: &yes}}
	mustReconcile(t, g)
	if len(g.table.state().Sandboxes) != 0 {
		t.Fatal("half-adopted pod registered")
	}
	p.Labels = map[string]string{sandboxbinding.LabelClaimUID: "c1"}
	p.Annotations = map[string]string{sandboxbinding.AnnotationClaimName: "alice"}
	mustReconcile(t, g)
	regs := g.Registrations()
	if len(regs) != 1 || regs[0].Binding.SPIFFEID != "spiffe://boxe.local/ns/team/sandbox/alice" {
		t.Fatalf("claimed: %+v", regs)
	}
}
