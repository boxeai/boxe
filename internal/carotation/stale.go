package carotation

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	corev1 "k8s.io/api/core/v1"
	eventsv1 "k8s.io/api/events/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/boxeai/boxe/internal/localca"
)

const (
	// ReportingController names the rotation job in the Events it writes.
	ReportingController = "boxe.dev/ca-rotate"
	// StaleReason is the Events' reason.
	StaleReason = "TrustBundleStale"
	// propagationMargin: a pod started this long after a root was published
	// may still have copied the bundle without it, as the kubelet refreshes
	// ClusterTrustBundle projections on its own schedule.
	propagationMargin = 2 * time.Minute
)

// StalePods returns the pods that may hold a process which loaded
// spec.ReportStale's bundle before ca's root could be in it: they mount a
// ClusterTrustBundle of that signer and started before ca was added plus the
// propagation margin. The file itself follows the bundle; a process that
// read it does not.
func StalePods(pods []corev1.Pod, signer string, ca *localca.CA) []corev1.Pod {
	cutoff := ca.AddedAt.Add(propagationMargin)
	var out []corev1.Pod
	for _, p := range pods {
		if p.Status.StartTime == nil || !p.Status.StartTime.Time.Before(cutoff) || p.DeletionTimestamp != nil {
			continue
		}
		if p.Status.Phase != corev1.PodRunning && p.Status.Phase != corev1.PodPending {
			continue
		}
		if mountsBundle(p, signer) {
			out = append(out, p)
		}
	}
	return out
}

func mountsBundle(p corev1.Pod, signer string) bool {
	for _, v := range p.Spec.Volumes {
		if v.Projected == nil {
			continue
		}
		for _, src := range v.Projected.Sources {
			if b := src.ClusterTrustBundle; b != nil && b.SignerName != nil && *b.SignerName == signer {
				return true
			}
		}
	}
	return false
}

// reportStale writes a Warning Event on every stale pod when a root is added
// (it will fail once that root signs) and when it becomes active (it fails
// now). It is a report: errors are logged, never returned.
func reportStale(ctx context.Context, cs kubernetes.Interface, spec Spec, pool *localca.Pool, changes []Change, now time.Time, log *slog.Logger) {
	for _, c := range changes {
		if c.Action != Added && c.Action != Activated {
			continue
		}
		ca := find(pool, c.CA)
		if ca == nil {
			continue
		}
		list, err := cs.CoreV1().Pods("").List(ctx, metav1.ListOptions{})
		if err != nil {
			log.Error("listing pods to report stale trust bundles", "err", err)
			return
		}
		stale := StalePods(list.Items, spec.ReportStale, ca)
		var note string
		if c.Action == Added {
			note = fmt.Sprintf("The %s CA %s signs from %s. This pod started before that root was published: a process in it that loaded its trust before then does not hold it, so its TLS through boxe fails from then. Restart such processes, or recreate the Sandbox, before then.",
				spec.Name, ca.ID, c.At.UTC().Format(time.RFC3339))
		} else {
			note = fmt.Sprintf("The %s CA %s now signs. This pod started before that root was published: a process in it that loaded its trust before then does not hold it, so its TLS through boxe fails. Restart such processes, or recreate the Sandbox.",
				spec.Name, ca.ID)
		}
		written := 0
		for _, p := range stale {
			ev := &eventsv1.Event{
				ObjectMeta:          metav1.ObjectMeta{Name: fmt.Sprintf("%s.%x", p.Name, now.UnixNano()), Namespace: p.Namespace},
				EventTime:           metav1.NewMicroTime(now),
				ReportingController: ReportingController,
				ReportingInstance:   spec.Name,
				Action:              string(c.Action),
				Reason:              StaleReason,
				Type:                corev1.EventTypeWarning,
				Regarding:           corev1.ObjectReference{APIVersion: "v1", Kind: "Pod", Namespace: p.Namespace, Name: p.Name, UID: p.UID},
				Note:                note,
			}
			if _, err := cs.EventsV1().Events(p.Namespace).Create(ctx, ev, metav1.CreateOptions{}); err != nil {
				log.Error("writing stale trust bundle Event", "pod", p.Namespace+"/"+p.Name, "err", err)
				continue
			}
			written++
		}
		log.Warn("pods whose trust bundle lacks the new root", "step", string(c.Action), "caID", ca.ID, "pods", len(stale), "events", written)
	}
}
