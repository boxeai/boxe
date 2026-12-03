// Package certrecord is the read-only record that a Sandbox Certificate was
// issued and installed, which boxectl sandbox reads (P5.5).
//
// Why it exists: nothing in Kubernetes recorded issuance. boxe-identity
// keeps no state per Sandbox (docs/dev/contracts/identity-service.md), and the
// Tunnel in boxe-node holds the certificate only in memory and logs it to its
// own stream, which a Sandbox's user cannot read. A user asking "can my
// Sandbox reach anything yet" needs to see that boxe-node holds a valid
// certificate for the Sandbox's pod.
//
// Why an Event: it is the smallest record there is. It adds no field or CRD,
// writes nothing to a Sandbox, claim or pod, and nothing reads it to decide:
// the gateway and the node enforce exactly as before. boxe-node creates one
// events.k8s.io/v1 Event per installed certificate (first issue and each
// renewal, so about one an hour per Sandbox, the same as the Event TTL),
// regarding the Sandbox's pod, with reportingController
// "boxe.dev/boxe-node" and reportingInstance the node's name. Admission
// policy boxe-node-certificate-events (deploy/charts/boxe/templates/boxe-node.yaml) lets only
// boxe-node, on its own node, write Events with that reportingController, so
// a record boxectl accepts (Valid) can come from nowhere else.
//
// The note carries the SPIFFE ID, the serial and the expiry, never key or
// certificate bytes.
package certrecord

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	eventsv1 "k8s.io/api/events/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
)

// The record's fixed fields.
const (
	ReportingController = "boxe.dev/boxe-node"
	Reason              = "SandboxCertificateIssued"
	Action              = "IssueSandboxCertificate"
)

// Issued is one record.
type Issued struct {
	Namespace, PodName string
	PodUID             types.UID
	// NodeName is the node whose boxe-node holds the certificate; the
	// Event's reportingInstance.
	NodeName string
	SPIFFEID string
	Serial   string
	NotAfter time.Time
	// At is when boxe-node installed it (the Event's eventTime).
	At time.Time
}

// note formats the Event's note. Parse reads it back; the field order and
// spelling are part of this package's contract with boxectl.
func note(i Issued) string {
	return fmt.Sprintf("Sandbox Certificate installed: spiffeID=%s serial=%s notAfter=%s",
		i.SPIFFEID, i.Serial, i.NotAfter.UTC().Format(time.RFC3339))
}

const notePrefix = "Sandbox Certificate installed: "

func parseNote(s string) (spiffeID, serial string, notAfter time.Time, err error) {
	rest, ok := strings.CutPrefix(s, notePrefix)
	if !ok {
		return "", "", time.Time{}, errors.New("not a certificate record")
	}
	f := strings.Fields(rest)
	if len(f) != 3 {
		return "", "", time.Time{}, errors.New("malformed certificate record")
	}
	vals := make([]string, 3)
	for i, k := range []string{"spiffeID=", "serial=", "notAfter="} {
		v, ok := strings.CutPrefix(f[i], k)
		if !ok || v == "" {
			return "", "", time.Time{}, errors.New("malformed certificate record")
		}
		vals[i] = v
	}
	if notAfter, err = time.Parse(time.RFC3339, vals[2]); err != nil {
		return "", "", time.Time{}, fmt.Errorf("malformed certificate record: %w", err)
	}
	return vals[0], vals[1], notAfter, nil
}

// Event builds the record's Event. now is the install time.
func Event(i Issued, now time.Time) *eventsv1.Event {
	return &eventsv1.Event{
		ObjectMeta: metav1.ObjectMeta{
			// The name client-go's recorders use: unique per pod and instant.
			Name:      fmt.Sprintf("%s.%x", i.PodName, now.UnixNano()),
			Namespace: i.Namespace,
		},
		EventTime:           metav1.NewMicroTime(now),
		ReportingController: ReportingController,
		ReportingInstance:   i.NodeName,
		Action:              Action,
		Reason:              Reason,
		Type:                corev1.EventTypeNormal,
		Regarding: corev1.ObjectReference{
			APIVersion: "v1", Kind: "Pod", Namespace: i.Namespace, Name: i.PodName, UID: i.PodUID,
		},
		Note: note(i),
	}
}

// Write creates the record. Errors are the caller's to log: a missing record
// only makes boxectl warn.
func Write(ctx context.Context, cs kubernetes.Interface, i Issued, now time.Time) error {
	_, err := cs.EventsV1().Events(i.Namespace).Create(ctx, Event(i, now), metav1.CreateOptions{})
	return err
}

// FieldSelector narrows a core/v1 Event list to one pod's records. The
// server-side filter is a convenience; Latest checks every field again.
func FieldSelector(podUID types.UID) string {
	return "involvedObject.uid=" + string(podUID) + ",reason=" + Reason
}

// FromEvent reads one core/v1 Event (the API server serves the events.k8s.io
// Events boxe-node writes in core/v1 too) as a record for pod, and reports
// whether it is one: written by boxe-node on the pod's own node, regarding
// this pod UID, with a well-formed note.
func FromEvent(ev *corev1.Event, pod *corev1.Pod) (Issued, bool) {
	if ev == nil || pod == nil || pod.Spec.NodeName == "" {
		return Issued{}, false
	}
	if ev.ReportingController != ReportingController || ev.ReportingInstance != pod.Spec.NodeName ||
		ev.Reason != Reason || ev.Namespace != pod.Namespace ||
		ev.InvolvedObject.Kind != "Pod" || ev.InvolvedObject.UID != pod.UID || ev.InvolvedObject.Name != pod.Name {
		return Issued{}, false
	}
	id, serial, notAfter, err := parseNote(ev.Message)
	if err != nil {
		return Issued{}, false
	}
	at := ev.EventTime.Time
	if at.IsZero() {
		at = ev.LastTimestamp.Time
	}
	if s := ev.Series; s != nil && s.LastObservedTime.After(at) {
		at = s.LastObservedTime.Time
	}
	return Issued{Namespace: pod.Namespace, PodName: pod.Name, PodUID: pod.UID, NodeName: ev.ReportingInstance,
		SPIFFEID: id, Serial: serial, NotAfter: notAfter, At: at}, true
}

// Latest returns the newest valid record for pod among events, by expiry
// then install time.
func Latest(events []corev1.Event, pod *corev1.Pod) (Issued, bool) {
	var best Issued
	found := false
	for i := range events {
		r, ok := FromEvent(&events[i], pod)
		if !ok {
			continue
		}
		if !found || r.NotAfter.After(best.NotAfter) || (r.NotAfter.Equal(best.NotAfter) && r.At.After(best.At)) {
			best, found = r, true
		}
	}
	return best, found
}
