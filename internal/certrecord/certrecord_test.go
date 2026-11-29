package certrecord

import (
	"context"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	eventsv1 "k8s.io/api/events/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

// toCore is the API server's events.k8s.io/v1 to core/v1 conversion, for
// the fields the record uses.
func toCore(e *eventsv1.Event) corev1.Event {
	return corev1.Event{
		ObjectMeta: e.ObjectMeta, EventTime: e.EventTime, ReportingController: e.ReportingController,
		ReportingInstance: e.ReportingInstance, Action: e.Action, Reason: e.Reason, Type: e.Type,
		InvolvedObject: e.Regarding, Message: e.Note,
	}
}

func testPod() *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team", Name: "sbx", UID: "pod-uid"},
		Spec:       corev1.PodSpec{NodeName: "node-1"},
	}
}

func testIssued(serial string, notAfter time.Time) Issued {
	return Issued{Namespace: "team", PodName: "sbx", PodUID: "pod-uid", NodeName: "node-1",
		SPIFFEID: "spiffe://boxe.local/ns/team/sandbox/a", Serial: serial, NotAfter: notAfter}
}

func TestRoundTrip(t *testing.T) {
	now := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	in := testIssued("ab12", now.Add(time.Hour))
	ev := toCore(Event(in, now))
	got, ok := FromEvent(&ev, testPod())
	if !ok {
		t.Fatalf("record not read back: %+v", ev)
	}
	in.At = now
	if got != in {
		t.Fatalf("got %+v, want %+v", got, in)
	}
	if ev.Name == "" || ev.Type != corev1.EventTypeNormal || ev.Action != Action {
		t.Fatalf("event %+v", ev)
	}
}

func TestOnlyBoxeNodeOnThePodsNodeForThisPod(t *testing.T) {
	now := time.Now()
	good := toCore(Event(testIssued("ab12", now.Add(time.Hour)), now))
	for name, mutate := range map[string]func(*corev1.Event){
		"another controller":      func(e *corev1.Event) { e.ReportingController = "someone/else" },
		"another node":            func(e *corev1.Event) { e.ReportingInstance = "node-2" },
		"another pod UID":         func(e *corev1.Event) { e.InvolvedObject.UID = "old-uid" },
		"another pod name":        func(e *corev1.Event) { e.InvolvedObject.Name = "other" },
		"not a pod":               func(e *corev1.Event) { e.InvolvedObject.Kind = "Sandbox" },
		"another reason":          func(e *corev1.Event) { e.Reason = "Scheduled" },
		"another namespace":       func(e *corev1.Event) { e.Namespace = "other" },
		"malformed note":          func(e *corev1.Event) { e.Message = "Sandbox Certificate installed: spiffeID=x" },
		"note without prefix":     func(e *corev1.Event) { e.Message = "hello" },
		"unparseable expiry":      func(e *corev1.Event) { e.Message = notePrefix + "spiffeID=a serial=b notAfter=soon" },
		"empty value in the note": func(e *corev1.Event) { e.Message = notePrefix + "spiffeID= serial=b notAfter=2026-01-01T00:00:00Z" },
	} {
		ev := good
		mutate(&ev)
		if _, ok := FromEvent(&ev, testPod()); ok {
			t.Errorf("%s: accepted", name)
		}
	}
	unscheduled := testPod()
	unscheduled.Spec.NodeName = ""
	if _, ok := FromEvent(&good, unscheduled); ok {
		t.Error("accepted for a pod on no node")
	}
}

func TestLatestPicksTheNewestCertificate(t *testing.T) {
	now := time.Now()
	old := toCore(Event(testIssued("old", now.Add(10*time.Minute)), now.Add(-50*time.Minute)))
	renewed := toCore(Event(testIssued("new", now.Add(time.Hour)), now))
	forged := renewed
	forged.ReportingController = "x"
	forged.Message = notePrefix + "spiffeID=spiffe://x serial=forged notAfter=2099-01-01T00:00:00Z"
	got, ok := Latest([]corev1.Event{renewed, forged, old}, testPod())
	if !ok || got.Serial != "new" {
		t.Fatalf("got %+v %v, want serial new", got, ok)
	}
	if _, ok := Latest(nil, testPod()); ok {
		t.Fatal("record from no events")
	}
}

func TestWriteCreatesAnEventsV1Event(t *testing.T) {
	cs := fake.NewClientset()
	now := time.Now()
	if err := Write(context.Background(), cs, testIssued("ab12", now.Add(time.Hour)), now); err != nil {
		t.Fatal(err)
	}
	l, err := cs.EventsV1().Events("team").List(context.Background(), metav1.ListOptions{})
	if err != nil || len(l.Items) != 1 {
		t.Fatalf("events %v %v", l, err)
	}
	e := l.Items[0]
	if e.ReportingController != ReportingController || e.ReportingInstance != "node-1" || e.Regarding.UID != "pod-uid" {
		t.Fatalf("event %+v", e)
	}
	if FieldSelector("pod-uid") != "involvedObject.uid=pod-uid,reason="+Reason {
		t.Fatal(FieldSelector("pod-uid"))
	}
}
