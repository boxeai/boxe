package nodeagent

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	eventsv1 "k8s.io/api/events/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/boxeai/boxe/internal/certrecord"
	"github.com/boxeai/boxe/internal/sandboxbinding"
)

func noticePolicy(ns, name string, sel map[string]string) *networkingv1.NetworkPolicy {
	return &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, UID: types.UID(ns + "/" + name)},
		Spec:       networkingv1.NetworkPolicySpec{PodSelector: metav1.LabelSelector{MatchLabels: sel}},
	}
}

func noticeReg(ns, name, iface string) Registration {
	return Registration{Interface: iface, Binding: sandboxbinding.Binding{
		Namespace: ns, PodName: name, PodUID: types.UID("uid-" + name),
	}}
}

type noticeFixture struct {
	n        *NetworkPolicyNotice
	policies []*networkingv1.NetworkPolicy
	synced   bool
	labels   map[string]map[string]string // pod name -> labels
	skipped  map[string]string            // iface -> what
	skipErr  map[string]error
	emitErr  error
	events   []*eventsv1.Event
	now      time.Time
}

func newNoticeFixture() *noticeFixture {
	f := &noticeFixture{synced: true, labels: map[string]map[string]string{}, skipped: map[string]string{},
		skipErr: map[string]error{}, now: time.Unix(1_800_000_000, 0)}
	f.n = &NetworkPolicyNotice{
		Node: "node-a",
		Policies: func() ([]*networkingv1.NetworkPolicy, bool) {
			return append([]*networkingv1.NetworkPolicy(nil), f.policies...), f.synced
		},
		PodLabels: func(ns, name string, uid types.UID) (map[string]string, bool) {
			l, ok := f.labels[name]
			return l, ok && uid == types.UID("uid-"+name)
		},
		Skipped: func(iface string) (string, error) { return f.skipped[iface], f.skipErr[iface] },
		Emit: func(_ context.Context, ev *eventsv1.Event) error {
			if f.emitErr != nil {
				return f.emitErr
			}
			f.events = append(f.events, ev)
			return nil
		},
		Now: func() time.Time { return f.now },
	}
	return f
}

func (f *noticeFixture) regarding() []string {
	var out []string
	for _, e := range f.events {
		out = append(out, e.Regarding.Namespace+"/"+e.Regarding.Name)
	}
	return out
}

func noticeEq(a, b []string) bool { return strings.Join(a, ",") == strings.Join(b, ",") }

// TestNetworkPolicyNotice: an Event regards each NetworkPolicy whose podSelector selects
// a registered Sandbox pod whose veth has programs behind the head program,
// and no other: not one selecting a non-Sandbox pod, a Sandbox pod whose
// veth has none, or a pod in another namespace.
func TestNetworkPolicyNotice(t *testing.T) {
	f := newNoticeFixture()
	f.n.Add(noticeReg("team", "box-1", "veth1"))
	f.n.Add(noticeReg("team", "box-2", "veth2"))
	f.n.Add(noticeReg("other", "box-3", "veth3"))
	f.labels["box-1"] = map[string]string{"app": "agent", "boxe.dev/class": "small"}
	f.labels["box-2"] = map[string]string{"app": "agent", "boxe.dev/class": "big"}
	f.labels["box-3"] = map[string]string{"app": "agent"}
	f.skipped["veth1"] = "1 tc ingress filter"
	f.skipped["veth3"] = "" // nothing behind the head program
	f.policies = []*networkingv1.NetworkPolicy{
		noticePolicy("team", "all", nil),                                        // selects box-1 and box-2
		noticePolicy("team", "big", map[string]string{"boxe.dev/class": "big"}), // box-2 only: nothing skipped there
		noticePolicy("team", "web", map[string]string{"app": "web"}),            // a non-Sandbox pod
		noticePolicy("other", "all", nil),                                       // box-3: nothing skipped
		noticePolicy("boxe-system", "credprovider", nil),                        // no Sandbox pod there
	}
	f.n.Pass(context.Background())
	if got := f.regarding(); !noticeEq(got, []string{"team/all"}) {
		t.Fatalf("Events regard %v, want [team/all]", got)
	}
	ev := f.events[0]
	if ev.Type != "Warning" || ev.Reason != NoticeReason || ev.ReportingController != certrecord.ReportingController ||
		ev.ReportingInstance != "node-a" || ev.Regarding.Kind != "NetworkPolicy" || ev.Regarding.UID != "team/all" ||
		ev.Related == nil || ev.Related.Name != "box-1" || ev.Namespace != "team" {
		t.Errorf("Event: %+v", ev)
	}
	if !strings.Contains(ev.Note, "node node-a (box-1)") || !strings.Contains(ev.Note, "1 tc ingress filter on box-1") {
		t.Errorf("note: %s", ev.Note)
	}

	// Again within NoticeEvery: nothing new.
	f.now = f.now.Add(NoticeEvery - time.Second)
	f.n.Pass(context.Background())
	if len(f.events) != 1 {
		t.Fatalf("%d Events within the interval, want 1", len(f.events))
	}
	// After NoticeEvery, while it holds: written again.
	f.now = f.now.Add(2 * time.Second)
	f.n.Pass(context.Background())
	if len(f.events) != 2 {
		t.Fatalf("%d Events after the interval, want 2", len(f.events))
	}

	// The programs go: nothing. They come back: written at once.
	f.skipped["veth1"] = ""
	f.now = f.now.Add(time.Second)
	f.n.Pass(context.Background())
	f.skipped["veth1"] = "1 TCX egress program"
	f.skipped["veth2"] = "1 TCX egress program"
	f.now = f.now.Add(time.Second)
	f.n.Pass(context.Background())
	if got := f.regarding()[2:]; !noticeEq(got, []string{"team/all", "team/big"}) {
		t.Fatalf("after the programs came back: %v", got)
	}
	if n := f.events[2].Note; !strings.Contains(n, "2 Sandbox pods on node node-a (box-1, box-2)") {
		t.Errorf("note: %s", n)
	}

	// An unregistered pod no longer counts.
	f.n.Remove(noticeReg("team", "box-1", "veth1"))
	f.n.Remove(noticeReg("team", "box-2", "veth2"))
	f.now = f.now.Add(NoticeEvery)
	before := len(f.events)
	f.n.Pass(context.Background())
	if len(f.events) != before {
		t.Fatalf("Events for unregistered pods: %v", f.regarding()[before:])
	}
}

// TestNetworkPolicyNoticeFailures: an unsynced cache, a failed check of an interface and
// a pod whose labels are unknown write nothing; a failed write is tried
// again after noticeRetry, not on every pass.
func TestNetworkPolicyNoticeFailures(t *testing.T) {
	f := newNoticeFixture()
	f.n.Add(noticeReg("team", "box-1", "veth1"))
	f.labels["box-1"] = map[string]string{"app": "agent"}
	f.policies = []*networkingv1.NetworkPolicy{noticePolicy("team", "all", nil)}
	f.skipped["veth1"] = "1 tc ingress filter"

	f.synced = false
	f.n.Pass(context.Background())
	f.synced = true
	f.skipErr["veth1"] = errors.New("netlink")
	f.n.Pass(context.Background())
	delete(f.skipErr, "veth1")
	delete(f.labels, "box-1")
	f.n.Pass(context.Background())
	if len(f.events) != 0 {
		t.Fatalf("Events: %v", f.regarding())
	}
	f.labels["box-1"] = map[string]string{"app": "agent"}

	f.emitErr = errors.New("forbidden")
	f.n.Pass(context.Background())
	f.emitErr = nil
	f.now = f.now.Add(noticeRetry - time.Second)
	f.n.Pass(context.Background())
	if len(f.events) != 0 {
		t.Fatalf("written again before noticeRetry: %v", f.regarding())
	}
	f.now = f.now.Add(2 * time.Second)
	f.n.Pass(context.Background())
	if len(f.events) != 1 {
		t.Fatalf("%d Events after noticeRetry, want 1", len(f.events))
	}
}

// TestNetworkPolicyNoticeBounded: one pass writes at most noticeMaxPerPass Events; the rest
// follow on the next.
func TestNetworkPolicyNoticeBounded(t *testing.T) {
	f := newNoticeFixture()
	f.n.Add(noticeReg("team", "box-1", "veth1"))
	f.labels["box-1"] = map[string]string{}
	f.skipped["veth1"] = "1 tc ingress filter"
	for i := range noticeMaxPerPass + 5 {
		f.policies = append(f.policies, noticePolicy("team", "p"+string(rune('a'+i)), nil))
	}
	f.n.Pass(context.Background())
	if len(f.events) != noticeMaxPerPass {
		t.Fatalf("%d Events in one pass, want %d", len(f.events), noticeMaxPerPass)
	}
	f.n.Pass(context.Background())
	if len(f.events) != noticeMaxPerPass+5 {
		t.Fatalf("%d Events after two passes, want %d", len(f.events), noticeMaxPerPass+5)
	}
}

// TestNetworkPolicyNoticeNoteLength: the note fits the API's limit with many pods.
func TestNetworkPolicyNoticeNoteLength(t *testing.T) {
	names := make([]string, 50)
	for i := range names {
		names[i] = strings.Repeat("x", 60) + string(rune('a'+i%26))
	}
	ev := NoticeEvent(noticePolicy("ns", "p", nil), "node", names, "u", strings.Repeat("1 tc ingress filter, ", 40), time.Unix(0, 0))
	if len(ev.Note) > noticeMaxNote {
		t.Fatalf("note is %d bytes", len(ev.Note))
	}
	if !strings.Contains(ev.Note, "and 47 more") {
		t.Errorf("note: %s", ev.Note)
	}
}

// TestNetworkPolicyNoticeOnlyPolicyNamespaces: a Sandbox pod's veth is read
// only when its namespace has a NetworkPolicy.
func TestNetworkPolicyNoticeOnlyPolicyNamespaces(t *testing.T) {
	f := newNoticeFixture()
	f.n.Add(noticeReg("team", "box-1", "veth1"))
	f.n.Add(noticeReg("other", "box-2", "veth2"))
	f.labels["box-1"] = map[string]string{}
	f.labels["box-2"] = map[string]string{}
	f.skipped["veth1"] = "1 tc ingress filter"
	f.skipped["veth2"] = "1 tc ingress filter"
	f.policies = []*networkingv1.NetworkPolicy{noticePolicy("team", "all", nil)}
	var read []string
	f.n.Skipped = func(iface string) (string, error) {
		read = append(read, iface)
		return f.skipped[iface], nil
	}
	f.n.Pass(context.Background())
	if !noticeEq(read, []string{"veth1"}) {
		t.Fatalf("veths read: %v, want only veth1", read)
	}
	if !noticeEq(f.regarding(), []string{"team/all"}) {
		t.Fatalf("Events: %v", f.regarding())
	}
}

// TestNetworkPolicyNoticeLongName: a policy name of the maximum length still
// gives a valid Event name.
func TestNetworkPolicyNoticeLongName(t *testing.T) {
	// Cut at 236 characters, the name would end in a dot.
	long := strings.Repeat("a", 235) + "." + strings.Repeat("b", 17)
	ev := NoticeEvent(noticePolicy("ns", long, nil), "node", []string{"box-1"}, "u", "1 tc ingress filter", time.Unix(1_800_000_000, 0))
	if len(ev.Name) > 253 || strings.Contains(ev.Name, "..") || !strings.HasPrefix(ev.Name, long[:235]+".") {
		t.Fatalf("event name %d chars: %s", len(ev.Name), ev.Name)
	}
	if ev.Regarding.Name != long {
		t.Fatalf("regarding %s", ev.Regarding.Name)
	}
}
