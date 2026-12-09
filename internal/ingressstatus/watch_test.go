package ingressstatus

import (
	"context"
	"errors"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// TestWatcherOnChangeOnSyncAndRecovery proves that an empty IngressPolicy
// cache pokes onChange as soon as it syncs (so boxe-controller becomes ready
// without waiting for a resync tick) and again when a failing watch recovers.
func TestWatcherOnChangeOnSyncAndRecovery(t *testing.T) {
	poke := make(chan struct{}, 8)
	onChange := func() {
		select {
		case poke <- struct{}{}:
		default:
		}
	}
	lw := &fakeLW{list: func() []unstructured.Unstructured { return nil }}
	w, err := newWatcher(lw, nil, onChange)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	w.Run(ctx)

	select {
	case <-poke:
	case <-time.After(5 * time.Second):
		t.Fatal("onChange did not fire after empty cache sync")
	}
	if _, err := w.State(); err != nil {
		t.Fatalf("State after sync: %v", err)
	}

	// Drain any extra pokes, simulate a failing watch and recovery.
	for len(poke) > 0 {
		<-poke
	}
	w.report(errors.New("apiserver down"))
	if _, err := w.State(); err == nil {
		t.Fatal("State succeeded while watch failing")
	}
	w.report(nil)
	select {
	case <-poke:
	case <-time.After(time.Second):
		t.Fatal("onChange did not fire on watch recovery")
	}
	if _, err := w.State(); err != nil {
		t.Fatalf("State after recovery: %v", err)
	}
}
