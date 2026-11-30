package runtimecheck

import (
	"context"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	nodev1 "k8s.io/api/node/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	runtimeapi "k8s.io/cri-api/pkg/apis/runtime/v1"
)

// containerd 2.3's verbose Status, cut down (kind on boxe2, 2026-11-30).
const info = `{"containerd":{"runtimes":{"kata-qemu":{"privileged_without_host_devices":true,"runtimeType":"io.containerd.kata-qemu.v2"},
"runc":{"privileged_without_host_devices":false,"runtimeType":"io.containerd.runc.v2"},"odd":{"runtimeType":"x"}}}}`

func TestParse(t *testing.T) {
	for _, tc := range []struct {
		info    map[string]string
		handler string
		ok      bool
		err     string
	}{
		{map[string]string{"config": info}, "kata-qemu", true, ""},
		{map[string]string{"config": info}, "runc", false, "privileged_without_host_devices = false"},
		{map[string]string{"config": info}, "odd", false, "reports no privileged_without_host_devices"},
		{map[string]string{"config": info}, "nosuch", false, "no handler"},
		{map[string]string{}, "kata-qemu", false, "reports no config"},
		{map[string]string{"config": "{"}, "kata-qemu", false, "config"},
	} {
		ok, err := Parse(tc.info, tc.handler)
		if ok != tc.ok || (tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err))) {
			t.Errorf("%s: %v %v, want %v %q", tc.handler, ok, err, tc.ok, tc.err)
		}
	}
}

type fakeCRI struct {
	runtimeapi.RuntimeServiceClient
	calls int
}

func (f *fakeCRI) Status(context.Context, *runtimeapi.StatusRequest, ...grpc.CallOption) (*runtimeapi.StatusResponse, error) {
	f.calls++
	return &runtimeapi.StatusResponse{Info: map[string]string{"config": info}}, nil
}

// The RuntimeClass names the handler; answers are cached for TTL.
func TestChecker(t *testing.T) {
	kube := fake.NewClientset(&nodev1.RuntimeClass{ObjectMeta: metav1.ObjectMeta{Name: "kata"}, Handler: "kata-qemu"},
		&nodev1.RuntimeClass{ObjectMeta: metav1.ObjectMeta{Name: "plain"}, Handler: "runc"})
	cri := &fakeCRI{}
	now := time.Unix(0, 0)
	c := &Checker{CRI: cri, Kube: kube, TTL: time.Minute, Now: func() time.Time { return now }}
	ctx := context.Background()
	if ok, err := c.Safe(ctx, "kata"); !ok || err != nil {
		t.Fatalf("kata: %v %v", ok, err)
	}
	if ok, _ := c.Safe(ctx, "plain"); ok {
		t.Fatal("runc is safe")
	}
	if ok, _ := c.Safe(ctx, "missing"); ok {
		t.Fatal("a missing RuntimeClass is safe")
	}
	if ok, _ := c.Safe(ctx, ""); ok {
		t.Fatal("no RuntimeClass is safe")
	}
	_, _ = c.Safe(ctx, "kata")
	if cri.calls != 2 {
		t.Fatalf("%d CRI calls, want 2 (cached)", cri.calls)
	}
	now = now.Add(2 * time.Minute)
	_, _ = c.Safe(ctx, "kata")
	if cri.calls != 3 {
		t.Fatalf("%d CRI calls after the TTL", cri.calls)
	}
}
