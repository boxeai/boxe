package sandboxcli

import (
	"context"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func TestSnapshotPauseResumeAndFromSnapshot(t *testing.T) {
	o := standard(t)
	o.dyn = append(o.dyn, boxeObj(t, readyStatus(t)))
	w := newWorld(t, o)

	// 1. snapshot --no-wait creates SandboxSnapshot with spec.sourceSandbox.
	code, _, errOut := w.run("", "snapshot", "snap-1", "--from", testClaim, "--no-wait")
	if code != ExitOK {
		t.Fatalf("snapshot: exit %d: %s", code, errOut)
	}
	gotSnap, err := w.dyn.Resource(BoxeSnapshotGVR).Namespace(testNS).Get(context.Background(), "snap-1", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get snap-1: %v", err)
	}
	src, _, _ := unstructured.NestedString(gotSnap.Object, "spec", "sourceSandbox")
	if src != testClaim {
		t.Fatalf("sourceSandbox = %q, want %q", src, testClaim)
	}

	// 2. create --from-snapshot sets spec.fromSnapshot.
	code, _, errOut = w.run("", "create", "fork-1", "--class", "coding", "--from-snapshot", "snap-1", "--no-wait")
	if code != ExitOK {
		t.Fatalf("create --from-snapshot: exit %d: %s", code, errOut)
	}
	gotFork, err := w.dyn.Resource(BoxeSandboxGVR).Namespace(testNS).Get(context.Background(), "fork-1", metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get fork-1: %v", err)
	}
	fromSnap, _, _ := unstructured.NestedString(gotFork.Object, "spec", "fromSnapshot")
	if fromSnap != "snap-1" {
		t.Fatalf("fromSnapshot = %q, want snap-1", fromSnap)
	}

	// 3. pause & resume patch spec.paused.
	code, out, errOut := w.run("", "pause", testClaim, "--no-wait")
	if code != ExitOK || !strings.Contains(out, "paused") {
		t.Fatalf("pause: exit %d out=%q err=%q", code, out, errOut)
	}
	gotSbx, err := w.dyn.Resource(BoxeSandboxGVR).Namespace(testNS).Get(context.Background(), testClaim, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	paused, _, _ := unstructured.NestedBool(gotSbx.Object, "spec", "paused")
	if !paused {
		t.Fatalf("expected spec.paused=true after pause")
	}

	code, out, errOut = w.run("", "resume", testClaim, "--no-wait")
	if code != ExitOK || !strings.Contains(out, "resumed") {
		t.Fatalf("resume: exit %d out=%q err=%q", code, out, errOut)
	}
	gotSbx, err = w.dyn.Resource(BoxeSandboxGVR).Namespace(testNS).Get(context.Background(), testClaim, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	paused, _, _ = unstructured.NestedBool(gotSbx.Object, "spec", "paused")
	if paused {
		t.Fatalf("expected spec.paused=false after resume")
	}
}
