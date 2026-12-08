package nodeagent

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	eventsv1 "k8s.io/api/events/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"

	"github.com/boxeai/boxe/internal/certrecord"
)

// NotEnforcingTaint is the startup taint sandbox nodes join with.
// boxe-node removes it from its own node once the rule set is in place and
// the node is healthy, and puts it back whenever it finds the table missing
// or not as built, or a pod interface has a bypass.
var NotEnforcingTaint = corev1.Taint{Key: "boxe.dev/not-enforcing", Effect: corev1.TaintEffectNoSchedule}

// NodeTaint is Taint on one Node through the API server. It only ever reads
// and patches the node named Node; the install's admission policy refuses
// any other patch by boxe-node.
type NodeTaint struct {
	Client kubernetes.Interface
	Node   string
}

func hasTaint(n *corev1.Node) bool {
	return slices.ContainsFunc(n.Spec.Taints, isNotEnforcing)
}

func isNotEnforcing(t corev1.Taint) bool {
	return t.Key == NotEnforcingTaint.Key && t.Effect == NotEnforcingTaint.Effect
}

// Present implements Taint.
func (t *NodeTaint) Present(ctx context.Context) (bool, error) {
	n, err := t.Client.CoreV1().Nodes().Get(ctx, t.Node, metav1.GetOptions{})
	if err != nil {
		return false, err
	}
	return hasTaint(n), nil
}

// Add implements Taint.
func (t *NodeTaint) Add(ctx context.Context) error {
	return t.update(ctx, func(ts []corev1.Taint) ([]corev1.Taint, bool) {
		if slices.ContainsFunc(ts, isNotEnforcing) {
			return ts, false
		}
		now := metav1.Now()
		add := NotEnforcingTaint
		add.TimeAdded = &now
		return append(slices.Clone(ts), add), true
	})
}

// Remove implements Taint.
func (t *NodeTaint) Remove(ctx context.Context) error {
	return t.update(ctx, func(ts []corev1.Taint) ([]corev1.Taint, bool) {
		if !slices.ContainsFunc(ts, isNotEnforcing) {
			return ts, false
		}
		return slices.DeleteFunc(slices.Clone(ts), isNotEnforcing), true
	})
}

// update rewrites the node's taint list with a JSON patch guarded by the
// resourceVersion it was read at, retrying on conflict, so concurrent
// changes to other taints are never lost.
func (t *NodeTaint) update(ctx context.Context, change func([]corev1.Taint) ([]corev1.Taint, bool)) error {
	for range 5 {
		n, err := t.Client.CoreV1().Nodes().Get(ctx, t.Node, metav1.GetOptions{})
		if err != nil {
			return err
		}
		taints, changed := change(n.Spec.Taints)
		if !changed {
			return nil
		}
		if taints == nil {
			taints = []corev1.Taint{}
		}
		patch, err := json.Marshal([]map[string]any{
			{"op": "test", "path": "/metadata/resourceVersion", "value": n.ResourceVersion},
			{"op": "add", "path": "/spec/taints", "value": taints},
		})
		if err != nil {
			return err
		}
		_, err = t.Client.CoreV1().Nodes().Patch(ctx, t.Node, types.JSONPatchType, patch, metav1.PatchOptions{})
		if err == nil {
			return nil
		}
		// A failed test op is 422 Invalid; a stale write is 409 Conflict.
		if !apierrors.IsConflict(err) && !apierrors.IsInvalid(err) {
			return err
		}
	}
	return fmt.Errorf("node %s kept changing; taint not updated", t.Node)
}

// NodeEvent builds a Warning Event regarding node, reported by boxe-node on
// that node: admission policy boxe-node-certificate-events lets only
// boxe-node on its own node write Events reported as boxe.dev/boxe-node.
// Node Events live in namespace default, as the kubelet's do.
func NodeEvent(node, reason, note string, now time.Time) *eventsv1.Event {
	return &eventsv1.Event{
		ObjectMeta:          metav1.ObjectMeta{Name: eventName(node, now), Namespace: metav1.NamespaceDefault},
		EventTime:           metav1.NewMicroTime(now),
		ReportingController: certrecord.ReportingController,
		ReportingInstance:   node,
		Action:              "KeepNotEnforcingTaint",
		Reason:              reason,
		Type:                corev1.EventTypeWarning,
		Regarding:           corev1.ObjectReference{APIVersion: "v1", Kind: "Node", Name: node},
		Note:                note,
	}
}

// eventName is <prefix>.<now in hex nanoseconds>, the prefix cut so the
// name stays a DNS subdomain within 253 characters.
func eventName(prefix string, now time.Time) string {
	suffix := fmt.Sprintf(".%x", now.UnixNano())
	if limit := 253 - len(suffix); len(prefix) > limit {
		// A DNS label part may not end in '.' or '-' before the next dot.
		prefix = strings.TrimRight(prefix[:limit], ".-")
	}
	return prefix + suffix
}

// Event creates a NodeEvent on the node: Reconciler.Event.
func (t *NodeTaint) Event(ctx context.Context, reason, note string) error {
	_, err := t.Client.EventsV1().Events(metav1.NamespaceDefault).Create(ctx, NodeEvent(t.Node, reason, note, time.Now()), metav1.CreateOptions{})
	return err
}
