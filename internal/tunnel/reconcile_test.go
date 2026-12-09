package tunnel

import (
	"context"
	"fmt"
	"net"
	"slices"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/boxeai/boxe/internal/enforce"
	"github.com/boxeai/boxe/internal/nodeagent"
	"github.com/boxeai/boxe/internal/sandboxcert"
)

// The interface-swap case end to end through the node agent's reconcile
// loop: Sandbox A's pod on interface vethx goes and Sandbox B's pod appears
// on a new link with the same name, with and without the loop having seen
// A's deletion. B's Tunnel presents only B's certificate; A's listener and
// certificate are gone before B's rules exist.

type memTable struct{ cur enforce.Current }

func (m *memTable) Read() (enforce.Current, error) { return m.cur, nil }
func (m *memTable) Apply(_ enforce.Current, to enforce.Elements) error {
	m.cur = enforce.Current{Exists: true, Current: true, Elements: to}
	return nil
}
func (m *memTable) Delete() error { m.cur = enforce.Current{}; return nil }

type links map[types.UID]nodeagent.Interface

func (l links) Resolve(_ context.Context, p *corev1.Pod) (nodeagent.Interface, error) {
	if i, ok := l[p.UID]; ok {
		return i, nil
	}
	return nodeagent.Interface{}, fmt.Errorf("no link for %s", p.Name)
}

func (l links) Valid(i nodeagent.Interface) bool {
	for _, v := range l {
		if v == i {
			return true
		}
	}
	return false
}

type healthy struct{}

func (healthy) Check(context.Context) error { return nil }

type pods struct {
	list      []*corev1.Pod
	sandboxes map[string]*metav1.ObjectMeta
}

func (p *pods) Pods() []*corev1.Pod { return p.list }
func (p *pods) Sandbox(ns, name string) *metav1.ObjectMeta {
	return p.sandboxes[ns+"/"+name]
}

// recorder sits between the loop and the Tunnel and logs the calls.
type recorder struct {
	*Tunnel
	log []string
}

func (r *recorder) Add(reg nodeagent.Registration) {
	r.log = append(r.log, "add "+reg.PodUID()+" "+reg.Interface)
	r.Tunnel.Add(reg)
}

func (r *recorder) Remove(reg nodeagent.Registration) {
	r.log = append(r.log, "remove "+reg.PodUID()+" "+reg.Interface)
	r.Tunnel.Remove(reg)
}

func TestReconcileInterfaceSwap(t *testing.T) {
	for _, seen := range []bool{true, false} {
		t.Run(fmt.Sprintf("deletion seen %v", seen), func(t *testing.T) {
			h := newHarness(t)
			yes, kata := true, "kata-qemu"
			src := &pods{sandboxes: map[string]*metav1.ObjectMeta{}}
			lk := links{}
			addPod := func(name, uid string, index int) {
				sbxUID := types.UID("sbx-" + uid)
				claimUID := "claim-" + uid
				src.sandboxes["team/"+name] = &metav1.ObjectMeta{Namespace: "team", Name: name, UID: sbxUID, OwnerReferences: []metav1.OwnerReference{
					{APIVersion: "extensions.agents.x-k8s.io/v1beta1", Kind: "SandboxClaim", Name: name, UID: types.UID(claimUID), Controller: &yes}}}
				src.list = append(src.list, &corev1.Pod{
					ObjectMeta: metav1.ObjectMeta{Namespace: "team", Name: name, UID: types.UID(uid),
						Labels:      map[string]string{"agents.x-k8s.io/claim-uid": claimUID},
						Annotations: map[string]string{"agents.x-k8s.io/claim-name": name},
						OwnerReferences: []metav1.OwnerReference{{APIVersion: "agents.x-k8s.io/v1beta1", Kind: "Sandbox",
							Name: name, UID: sbxUID, Controller: &yes}}},
					Spec:   corev1.PodSpec{NodeName: "n", RuntimeClassName: &kata},
					Status: corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "127.0.0.1"},
				})
				lk[types.UID(uid)] = nodeagent.Interface{Name: "vethx", Index: index}
				h.issuer.SetPod(sandboxcert.Identity{Version: 1, Namespace: "team", SandboxName: name, SandboxUID: string(sbxUID), PodUID: uid,
					ClaimName: name, ClaimUID: claimUID})
			}
			rec := &recorder{Tunnel: h.tun}
			base := 41000 + time.Now().Nanosecond()%5000
			r := &nodeagent.Reconciler{
				Config: nodeagent.Config{NodeName: "n", TrustDomain: td, SandboxRuntimeClasses: []string{kata}},
				Table:  &memTable{}, Resolver: lk, Health: healthy{}, Listeners: rec, Source: src,
				Uplinks: func() ([]string, error) { return []string{"eth0"}, nil },
				Ports:   nodeagent.NewAllocator(nodeagent.PortRange{Min: uint16(base), Max: uint16(base + 99)}, nil),
				Log:     testLog(),
			}
			reconcile := func() {
				t.Helper()
				if _, err := r.Reconcile(context.Background()); err != nil {
					t.Fatal(err)
				}
			}
			regOf := func(uid string) nodeagent.Registration {
				for _, reg := range r.Registrations() {
					if reg.PodUID() == uid {
						return reg
					}
				}
				t.Fatalf("no registration for %s", uid)
				return nodeagent.Registration{}
			}

			addPod("a", "uid-a", 10)
			reconcile()
			a := regOf("uid-a")
			h.waitCert(a)
			c := h.dial(a, "192.0.2.70:443")
			readLine(t, c)
			if got := h.record("192.0.2.70:443"); got.Identity.PodUID != "uid-a" {
				t.Fatalf("A presented %+v", got.Identity)
			}

			// A's pod goes; B's pod gets a new link named vethx.
			if seen {
				src.list = src.list[1:]
			}
			delete(lk, "uid-a")
			addPod("b", "uid-b", 11)
			reconcile()
			b := regOf("uid-b")
			if b.Interface != "vethx" {
				t.Fatalf("B on %s", b.Interface)
			}
			if want := []string{"add uid-a vethx", "remove uid-a vethx", "add uid-b vethx"}; !slices.Equal(rec.log, want) {
				t.Fatalf("calls %v, want %v", rec.log, want)
			}
			h.waitCert(b)
			c = h.dial(b, "192.0.2.71:443")
			readLine(t, c)
			got := h.record("192.0.2.71:443")
			if got.Identity.PodUID != "uid-b" || got.Identity.SandboxName != "b" || got.SPIFFEID != "spiffe://boxe.local/ns/team/sandbox/b" {
				t.Fatalf("B's listener on vethx presented %s %+v", got.SPIFFEID, got.Identity)
			}
			if _, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", a.TunnelPort), time.Second); err == nil {
				t.Fatal("A's listener still open")
			}
			for _, rc := range h.gw.Records() {
				if rc.Authority == "192.0.2.71:443" && rc.Identity.PodUID != "uid-b" {
					t.Fatalf("B's connection carried %+v", rc.Identity)
				}
			}
		})
	}
}
