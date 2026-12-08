package nodeagent

// The NetworkPolicy notice tells a NetworkPolicy's author when the policy
// has no effect on the Sandbox pods it selects.
//
// boxe-node's TCX head program, first on each Sandbox pod's host veth,
// keeps every packet from the tc filters and the TCX programs behind it. A
// CNI that enforces NetworkPolicy with such programs (the AWS VPC CNI's
// network policy agent) then does not apply it to Sandbox pods, and nothing
// in Kubernetes says so. boxe-node, which alone sees what its head program
// skips, writes a Warning Event regarding each NetworkPolicy whose
// podSelector selects a Sandbox pod registered on its node whose veth has
// programs behind the head program. A Sandbox pod whose veth has none, a
// pod that is not a registered Sandbox pod (boxe's own pods in boxe-system
// included: no pod there is registered) and a node where the head program
// skips nothing give no Event.
//
// The Event is a report: nothing reads it to decide, and confinement does
// not depend on NetworkPolicy. It is an events.k8s.io/v1 Event with
// reportingController "boxe.dev/boxe-node" and reportingInstance the node,
// created only (never updated), at most one per NetworkPolicy and node
// every NoticeEvery while the condition holds, so it stays listed under the
// policy while it holds (the API server keeps an Event an hour by default)
// without one per check.

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	eventsv1 "k8s.io/api/events/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"

	"github.com/boxeai/boxe/internal/certrecord"
)

// The notice's fixed fields; its reportingController is boxe-node's,
// certrecord.ReportingController.
const (
	NoticeReason = "NotAppliedToSandboxes"
	NoticeAction = "CheckNetworkPolicy"
)

// NoticeEvery is how often the notice is written again while it holds.
const NoticeEvery = 30 * time.Minute

// noticeRetry is how soon a failed write is tried again.
const noticeRetry = time.Minute

// noticeMaxPerPass bounds the Events one pass writes; the rest wait for the next.
const noticeMaxPerPass = 20

// noticeMaxNote is the events.k8s.io limit on an Event's note.
const noticeMaxNote = 1024

type noticePod struct {
	namespace, name string
	uid             types.UID
	iface           string
}

// NetworkPolicyNotice is a Listeners: it learns the node's registered
// Sandbox pods from the reconciler. Run checks them against the
// NetworkPolicies.
type NetworkPolicyNotice struct {
	Node string
	// Policies lists every NetworkPolicy, or reports that the cache has not
	// synced yet (ok false).
	Policies func() (ps []*networkingv1.NetworkPolicy, ok bool)
	// PodLabels returns the labels of the pod with this UID, or false.
	PodLabels func(namespace, name string, uid types.UID) (map[string]string, bool)
	// Skipped says what the head program keeps every packet from on the
	// interface (enforce.SkippedPrograms); "" for nothing.
	Skipped func(iface string) (string, error)
	// Emit creates the Event.
	Emit func(context.Context, *eventsv1.Event) error
	Now  func() time.Time
	Log  *slog.Logger
	// Every overrides NoticeEvery (tests).
	Every time.Duration

	mu   sync.Mutex
	pods map[types.UID]noticePod
	// next is when each NetworkPolicy's Event may be written again.
	next map[types.UID]time.Time
	// skipErr holds the interfaces whose check last failed, to log a
	// failure once.
	skipErr map[string]bool
}

// Add records a registered Sandbox pod.
func (n *NetworkPolicyNotice) Add(r Registration) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.pods == nil {
		n.pods = map[types.UID]noticePod{}
	}
	b := r.Binding
	n.pods[b.PodUID] = noticePod{namespace: b.Namespace, name: b.PodName, uid: b.PodUID, iface: r.Interface}
}

// Remove forgets one.
func (n *NetworkPolicyNotice) Remove(r Registration) {
	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.pods, r.Binding.PodUID)
}

// Run checks every interval and whenever poke delivers, until ctx ends.
func (n *NetworkPolicyNotice) Run(ctx context.Context, interval time.Duration, poke <-chan struct{}) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		n.Pass(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-poke:
		}
	}
}

// Pass checks the NetworkPolicies once and writes the Events that are due.
func (n *NetworkPolicyNotice) Pass(ctx context.Context) {
	policies, ok := n.Policies()
	if !ok {
		return
	}
	now := n.now()
	every := n.Every
	if every <= 0 {
		every = NoticeEvery
	}

	n.mu.Lock()
	pods := make([]noticePod, 0, len(n.pods))
	for _, p := range n.pods {
		pods = append(pods, p)
	}
	n.mu.Unlock()
	if n.next == nil {
		n.next = map[types.UID]time.Time{}
	}
	if n.skipErr == nil {
		n.skipErr = map[string]bool{}
	}

	// The Sandbox pods whose veth has programs behind the head program,
	// with their labels, by namespace. Only pods in a namespace that has a
	// NetworkPolicy are checked: a policy selects pods of its own namespace.
	type affected struct {
		noticePod
		labels  labels.Set
		skipped string
	}
	withPolicy := map[string]bool{}
	for _, np := range policies {
		withPolicy[np.Namespace] = true
	}
	byNS := map[string][]affected{}
	if len(pods) > 0 && len(policies) > 0 {
		for _, p := range pods {
			if !withPolicy[p.namespace] {
				continue
			}
			s, err := n.Skipped(p.iface)
			if err != nil {
				if !n.skipErr[p.iface] {
					n.log().Warn("reading the programs behind the head program failed; no NetworkPolicy notice for this Sandbox pod",
						"interface", p.iface, "namespace", p.namespace, "pod", p.name, "err", err)
				}
				n.skipErr[p.iface] = true
				continue
			}
			delete(n.skipErr, p.iface)
			if s == "" {
				continue
			}
			l, ok := n.PodLabels(p.namespace, p.name, p.uid)
			if !ok {
				continue
			}
			byNS[p.namespace] = append(byNS[p.namespace], affected{noticePod: p, labels: l, skipped: s})
		}
	}

	slices.SortFunc(policies, func(a, b *networkingv1.NetworkPolicy) int {
		return strings.Compare(a.Namespace+"/"+a.Name, b.Namespace+"/"+b.Name)
	})
	seen := map[types.UID]bool{}
	written := 0
	for _, np := range policies {
		var hit []affected
		if cands := byNS[np.Namespace]; len(cands) > 0 {
			sel, err := metav1.LabelSelectorAsSelector(&np.Spec.PodSelector)
			if err != nil {
				continue // the API server validates the selector
			}
			for _, c := range cands {
				if sel.Matches(c.labels) {
					hit = append(hit, c)
				}
			}
		}
		if len(hit) == 0 {
			continue // forgotten: a later match writes at once
		}
		seen[np.UID] = true
		if due, ok := n.next[np.UID]; ok && now.Before(due) {
			continue
		}
		if written >= noticeMaxPerPass {
			continue
		}
		written++
		slices.SortFunc(hit, func(a, b affected) int { return strings.Compare(a.name, b.name) })
		names := make([]string, len(hit))
		for i, h := range hit {
			names[i] = h.name
		}
		ev := NoticeEvent(np, n.Node, names, hit[0].uid, hit[0].skipped, now)
		if err := n.Emit(ctx, ev); err != nil {
			n.log().Warn("writing the NetworkPolicy notice failed", "namespace", np.Namespace, "networkPolicy", np.Name, "err", err)
			n.next[np.UID] = now.Add(noticeRetry)
			continue
		}
		n.log().Info("NetworkPolicy selects Sandbox pods it has no effect on; Event written",
			"namespace", np.Namespace, "networkPolicy", np.Name, "pods", len(hit), "skipped", hit[0].skipped)
		n.next[np.UID] = now.Add(every)
	}
	for uid := range n.next {
		if !seen[uid] {
			delete(n.next, uid)
		}
	}
}

// NoticeEvent builds the notice for np, which selects the Sandbox pods named
// (sorted; the first is the related object, with UID firstUID) on node,
// where the head program skips skipped on the first one's veth.
func NoticeEvent(np *networkingv1.NetworkPolicy, node string, names []string, firstUID types.UID, skipped string, now time.Time) *eventsv1.Event {
	shown := names
	more := ""
	if len(shown) > 3 {
		shown, more = shown[:3], fmt.Sprintf(" and %d more", len(names)-3)
	}
	pods := "Sandbox pod"
	if len(names) > 1 {
		pods = fmt.Sprintf("%d Sandbox pods", len(names))
	}
	note := fmt.Sprintf("Selects %s on node %s (%s%s). boxe-node's TCX head program on their host interfaces keeps every packet "+
		"from the programs behind it (%s on %s), so a CNI that enforces NetworkPolicy with tc or TCX programs does not apply "+
		"this policy to them. EgressPolicy and IngressPolicy confine Sandboxes.",
		pods, node, strings.Join(shown, ", "), more, skipped, names[0])
	if len(note) > noticeMaxNote {
		note = note[:noticeMaxNote]
	}
	return &eventsv1.Event{
		ObjectMeta: metav1.ObjectMeta{
			// The name client-go's recorders use: unique per object and
			// instant; the policy's name is cut to keep it within 253.
			Name:      noticeEventName(np.Name, now),
			Namespace: np.Namespace,
		},
		EventTime:           metav1.NewMicroTime(now),
		ReportingController: certrecord.ReportingController,
		ReportingInstance:   node,
		Action:              NoticeAction,
		Reason:              NoticeReason,
		Type:                corev1.EventTypeWarning,
		Regarding: corev1.ObjectReference{
			APIVersion: "networking.k8s.io/v1", Kind: "NetworkPolicy",
			Namespace: np.Namespace, Name: np.Name, UID: np.UID,
		},
		Related: &corev1.ObjectReference{
			APIVersion: "v1", Kind: "Pod", Namespace: np.Namespace, Name: names[0], UID: firstUID,
		},
		Note: note,
	}
}

// noticeEventName is <name>.<now in hex nanoseconds>, name cut so the
// result stays a DNS subdomain within 253 characters.
func noticeEventName(name string, now time.Time) string {
	suffix := fmt.Sprintf(".%x", now.UnixNano())
	if limit := 253 - len(suffix); len(name) > limit {
		// A DNS label part may not end in '.' or '-' before the next dot.
		name = strings.TrimRight(name[:limit], ".-")
	}
	return name + suffix
}

func (n *NetworkPolicyNotice) now() time.Time {
	if n.Now != nil {
		return n.Now()
	}
	return time.Now()
}

func (n *NetworkPolicyNotice) log() *slog.Logger {
	if n.Log != nil {
		return n.Log
	}
	return slog.Default()
}
