package ingressstatus

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/ingresspolicy"
)

// TestIngressStatusEnvtest runs boxe-controller's IngressPolicy
// status against a real kube-apiserver: Accepted True and False with the
// gateway's error and observedGeneration, and a new generation reported.
func TestIngressStatusEnvtest(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a kube-apiserver")
	}
	env := &envtest.Environment{CRDDirectoryPaths: []string{"../../deploy/charts/boxe/crds"}, ErrorIfCRDPathMissing: true}
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		dir, err := envtest.SetupEnvtestDefaultBinaryAssetsDirectory()
		if err != nil {
			t.Fatal(err)
		}
		env.BinaryAssetsDirectory, env.DownloadBinaryAssets, env.DownloadBinaryAssetsVersion = dir, true, "v1.37.0"
	}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("starting envtest: %v", err)
	}
	t.Cleanup(func() { _ = env.Stop() })
	c, err := client.New(cfg, client.Options{})
	if err != nil {
		t.Fatal(err)
	}
	dc, err := dynamic.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := c.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "team"}}); err != nil {
		t.Fatal(err)
	}
	policy := func(name, value string) string {
		return fmt.Sprintf(`
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: IngressPolicy
metadata: {name: %s, namespace: team}
spec:
  sandboxSelector: {matchLabels: {boxe.dev/profile: %q}}
  rules:
  - ports: [8080]
    from: [{creator: {}}, {sandboxes: {matchLabels: {boxe.dev/profile: caller}}}]
`, name, value)
	}
	for name, value := range map[string]string{"good": "x", "bad": "not a value!"} {
		if err := c.Create(ctx, obj(t, policy(name, value))); err != nil {
			t.Fatal(err)
		}
	}
	res := dc.Resource(PolicyGVR).Namespace("team")
	get := func(name string) *unstructured.Unstructured {
		t.Helper()
		u, err := res.Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	waitFor := func(what string, cond func() (bool, string)) {
		t.Helper()
		deadline := time.Now().Add(60 * time.Second)
		for {
			ok, last := cond()
			if ok {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s (last: %s)", what, last)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	accepted := func(name string) (*metav1.Condition, int64) {
		u := get(name)
		gen, conds := currentStatus(u)
		for i := range conds {
			if conds[i].Type == v1alpha1.ConditionAccepted {
				return &conds[i], gen
			}
		}
		return nil, gen
	}

	// boxe-controller as cmd/boxe-controller builds it.
	logs := &bytes.Buffer{}
	w, err := NewWatcher(cfg, slog.New(slog.NewTextHandler(logs, nil)), nil)
	if err != nil {
		t.Fatal(err)
	}
	w.Run(ctx)
	patch := func(ctx context.Context, r ingresspolicy.PolicyRef, p []byte) error {
		_, err := res.Patch(ctx, r.Name, types.JSONPatchType, p, metav1.PatchOptions{FieldManager: "boxe-controller"}, "status")
		return err
	}
	metrics := NewMetrics(prometheus.NewRegistry())
	ctrl := &Controller{Metrics: metrics, Log: slog.New(slog.NewTextHandler(logs, nil)), Patch: patch, Source: w.State}

	t.Run("accepted and invalid", func(t *testing.T) {
		waitFor("both conditions", func() (bool, string) {
			ctrl.Sync(ctx)
			g, _ := accepted("good")
			b, _ := accepted("bad")
			return g != nil && b != nil, logs.String()
		})
		g, gGen := accepted("good")
		if g.Status != metav1.ConditionTrue || g.Reason != v1alpha1.ReasonAccepted || g.ObservedGeneration != 1 || gGen != 1 {
			t.Errorf("good: %+v (status observedGeneration %d)", g, gGen)
		}
		b, _ := accepted("bad")
		wantErr := ingresspolicy.Check(get("bad").Object)
		if b.Status != metav1.ConditionFalse || b.Reason != v1alpha1.ReasonInvalid || wantErr == nil || !strings.Contains(b.Message, wantErr.Error()) {
			t.Errorf("bad: %+v, want False Invalid with %v", b, wantErr)
		}
		// A new generation is reported as such.
		u := get("good")
		_ = unstructured.SetNestedSlice(u.Object, []any{map[string]any{"ports": []any{int64(8080), int64(9090)}, "from": []any{map[string]any{"creator": map[string]any{}}}}}, "spec", "rules")
		if _, err := res.Update(ctx, u, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
		waitFor("generation 2 reported", func() (bool, string) {
			ctrl.Sync(ctx)
			g, gen := accepted("good")
			return g != nil && g.ObservedGeneration == 2 && gen == 2, fmt.Sprint(g)
		})
	})

}
