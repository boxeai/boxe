package ingressstatus

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/ingresspolicy"
)

// TestIngressStatusEnvtest (P5.6) runs boxe-controller's IngressPolicy
// status against a real kube-apiserver: Accepted True and False with the
// gateway's error and observedGeneration; then, with the CRD stripped of the
// widening field spec.sandboxSelector.matchLabels and restored, no status
// write in the window and the stored spec unchanged after it (D81 applied to
// IngressPolicy); the guard alone answers 422 under the stripped CRD; and a
// merge patch of status in the same window does prune (the premise).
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
	for _, ns := range []string{v1alpha1.IngressSchemaSentinelNamespace, "team"} {
		if err := c.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil {
			t.Fatal(err)
		}
	}
	manifest, err := os.ReadFile("../../deploy/charts/boxe/templates/ingress-schema-sentinel.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Create(ctx, obj(t, string(manifest))); err != nil {
		t.Fatal(err)
	}
	policy := func(name, value string) string {
		return fmt.Sprintf(`
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: IngressPolicy
metadata: {name: %s, namespace: team}
spec:
  sandboxSelector: {matchLabels: {boxe.dev/profile: %q}}
  rules:
  - ports: [8080]
    from: [{creator: {}}, {sandboxes: {matchLabels: {boxe.dev/profile: caller}}}]
`, name, value)
	}
	for name, value := range map[string]string{"good": "x", "bad": "not a value!", "merged": "x", "guarded": "x"} {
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
	writes := func() float64 { return testutil.ToFloat64(metrics.Writes.WithLabelValues("ok")) }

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
		// The sentinel gets no status.
		s, err := dc.Resource(PolicyGVR).Namespace(v1alpha1.IngressSchemaSentinelNamespace).Get(ctx, v1alpha1.IngressSchemaSentinelName, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := s.Object["status"]; ok {
			t.Errorf("the sentinel got a status: %v", s.Object["status"])
		}
	})

	original := map[string]any{}
	for _, n := range []string{"good", "bad", "merged", "guarded"} {
		original[n] = get(n).Object["spec"]
	}
	hasMatchLabels := func(name string) bool {
		_, ok, _ := unstructured.NestedMap(get(name).Object, "spec", "sandboxSelector", "matchLabels")
		return ok
	}
	crdKey := types.NamespacedName{Name: v1alpha1.IngressPolicyCRDName}
	crdObj := func() *unstructured.Unstructured {
		t.Helper()
		u := &unstructured.Unstructured{}
		u.SetGroupVersionKind(crdGVR.GroupVersion().WithKind("CustomResourceDefinition"))
		if err := c.Get(ctx, crdKey, u); err != nil {
			t.Fatal(err)
		}
		return u
	}
	realCRD := crdObj()
	strip := func() {
		t.Helper()
		u := crdObj()
		versions, _, _ := unstructured.NestedSlice(u.Object, "spec", "versions")
		v0 := versions[0].(map[string]any)
		unstructured.RemoveNestedField(v0, "schema", "openAPIV3Schema", "properties", "spec", "properties", "sandboxSelector", "properties", "matchLabels")
		// A CRD from before D82 has no preserve markers: it prunes.
		unpreserve(v0)
		versions[0] = v0
		_ = unstructured.SetNestedSlice(u.Object, versions, "spec", "versions")
		if err := c.Update(ctx, u); err != nil {
			t.Fatal(err)
		}
		waitFor("matchLabels pruned on read", func() (bool, string) { return !hasMatchLabels("good"), "" })
	}
	restore := func() {
		t.Helper()
		u := realCRD.DeepCopy()
		u.SetResourceVersion(crdObj().GetResourceVersion())
		if err := c.Update(ctx, u); err != nil {
			t.Fatal(err)
		}
		waitFor("matchLabels served again", func() (bool, string) { return hasMatchLabels("guarded"), "" })
	}
	specUnchanged := func(name string) {
		t.Helper()
		if got := get(name).Object["spec"]; !reflect.DeepEqual(got, original[name]) {
			t.Errorf("%s: stored spec changed\ngot  %v\nwant %v", name, got, original[name])
		}
	}

	t.Run("no writes under the stripped CRD", func(t *testing.T) {
		condBefore, _ := accepted("good")
		writesBefore := writes()
		strip()
		waitFor("the controller sees the pruned sentinel", func() (bool, string) {
			in, err := w.State()
			return err == nil && in.SentinelErr != nil, fmt.Sprint(err)
		})
		for i := 0; i < 5; i++ {
			ctrl.Sync(ctx)
			time.Sleep(100 * time.Millisecond)
		}
		if got := writes(); got != writesBefore {
			t.Errorf("%v status writes under the stripped CRD", got-writesBefore)
		}
		if testutil.ToFloat64(metrics.SentinelInvalid) != 1 {
			t.Error("the gauge does not report the pruned sentinel")
		}
		restore()
		for _, n := range []string{"good", "bad"} {
			specUnchanged(n)
		}
		if got, _ := accepted("good"); !reflect.DeepEqual(got, condBefore) {
			t.Errorf("condition changed across the window: %+v -> %+v", condBefore, got)
		}
		waitFor("trusted again", func() (bool, string) {
			ctrl.Sync(ctx)
			return testutil.ToFloat64(metrics.SentinelInvalid) == 0, ""
		})
	})

	statusCode := func(err error) int32 {
		var s apierrors.APIStatus
		if errors.As(err, &s) {
			return s.Status().Code
		}
		return 0
	}
	guarded := func(spec any) []byte {
		b, err := json.Marshal([]map[string]any{
			{"op": "test", "path": "/spec", "value": spec},
			{"op": "add", "path": "/status", "value": map[string]any{"observedGeneration": 1}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	// The guard alone, the state check bypassed: the test op fails with 422
	// and nothing is stored; a merge patch of status in the same window
	// stores the policy pruned (the premise of D81, for IngressPolicy).
	t.Run("guard under the stripped CRD", func(t *testing.T) {
		strip()
		err := patch(ctx, ingresspolicy.PolicyRef{Namespace: "team", Name: "guarded"}, guarded(original["guarded"]))
		if err == nil {
			t.Fatal("the guarded patch was accepted under the stripped CRD")
		}
		if code := statusCode(err); code != 422 {
			t.Errorf("failed test op: status %d (%v), want 422", code, err)
		}
		if _, err := res.Patch(ctx, "merged", types.MergePatchType, []byte(`{"status":{"observedGeneration":1}}`), metav1.PatchOptions{}, "status"); err != nil {
			t.Fatal(err)
		}
		restore()
		specUnchanged("guarded")
		if hasMatchLabels("merged") {
			t.Error("matchLabels survived a status write under the stripped CRD: the premise of D81 changed")
		}
	})
}

// unpreserve removes every x-kubernetes-preserve-unknown-fields marker in a
// CRD (or part of one): the CRD as it was before D82, which prunes.
func unpreserve(v any) {
	switch n := v.(type) {
	case map[string]any:
		delete(n, "x-kubernetes-preserve-unknown-fields")
		for _, c := range n {
			unpreserve(c)
		}
	case []any:
		for _, c := range n {
			unpreserve(c)
		}
	}
}
