package egress

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/policy"
	"github.com/samueltorres/boxe/internal/policystatus"
)

// TestStatusWritesUnderSkew runs boxe-controller's status writes
// against a real kube-apiserver whose EgressPolicy CRD is stripped of routes
// and restored. It pins the API server behaviour the decision rests on (a
// status write under the older schema stores the policy pruned, by merge
// patch and by apply patch alike), and shows that the controller never makes
// such a write: it writes nothing from an untrusted state, and its JSON-patch
// guard (test /spec) refuses the write with 422 even when that state check
// is bypassed.
func TestStatusWritesUnderSkew(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a kube-apiserver")
	}
	sandboxCRD := &apiextensionsv1.CustomResourceDefinition{
		ObjectMeta: metav1.ObjectMeta{Name: "sandboxes.agents.x-k8s.io"},
		Spec: apiextensionsv1.CustomResourceDefinitionSpec{
			Group: "agents.x-k8s.io", Scope: apiextensionsv1.NamespaceScoped,
			Names: apiextensionsv1.CustomResourceDefinitionNames{Plural: "sandboxes", Singular: "sandbox", Kind: "Sandbox", ListKind: "SandboxList"},
			Versions: []apiextensionsv1.CustomResourceDefinitionVersion{{Name: "v1beta1", Served: true, Storage: true,
				Schema: &apiextensionsv1.CustomResourceValidation{OpenAPIV3Schema: &apiextensionsv1.JSONSchemaProps{
					Type: "object", XPreserveUnknownFields: ptrTrue()}}}},
		},
	}
	env := &envtest.Environment{CRDDirectoryPaths: []string{"../../deploy/charts/boxe/crds"}, ErrorIfCRDPathMissing: true,
		CRDs: []*apiextensionsv1.CustomResourceDefinition{sandboxCRD}}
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
	for _, ns := range []string{v1alpha1.SchemaSentinelNamespace, "team"} {
		if err := c.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil {
			t.Fatal(err)
		}
	}
	sentinelManifest, err := os.ReadFile("../../deploy/charts/boxe/templates/schema-sentinel.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Create(ctx, mustUnstructured(t, string(sentinelManifest))); err != nil {
		t.Fatal(err)
	}
	policyManifest := func(name string) string {
		return fmt.Sprintf(`
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: EgressPolicy
metadata: {name: %s, namespace: team}
spec:
  sandboxSelector: {matchLabels: {boxe.dev/profile: x}}
  rules:
  - http: {hosts: [plain.example.com], routes: [{methods: [GET], paths: [/ok]}]}
  - https: {hosts: [api.example.com], routes: [{methods: [GET, POST], paths: [/v1/**]}]}
`, name)
	}
	for _, n := range []string{"a", "merged", "applied", "guarded"} {
		if err := c.Create(ctx, mustUnstructured(t, policyManifest(n))); err != nil {
			t.Fatal(err)
		}
	}
	res := dc.Resource(policyGVR).Namespace("team")
	get := func(name string) *unstructured.Unstructured {
		t.Helper()
		u, err := res.Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	hasRoutes := func(name string) bool {
		rules, _, _ := unstructured.NestedSlice(get(name).Object, "spec", "rules")
		_, ok, _ := unstructured.NestedSlice(rules[1].(map[string]any), "https", "routes")
		return ok
	}
	waitFor := func(what string, cond func() (bool, string)) {
		t.Helper()
		deadline := time.Now().Add(30 * time.Second)
		for {
			ok, last := cond()
			if ok {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s (last: %s)", what, last)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	original := map[string]any{}
	for _, n := range []string{"a", "merged", "applied", "guarded"} {
		original[n] = get(n).Object["spec"]
	}
	specUnchanged := func(name string) {
		t.Helper()
		if got := get(name).Object["spec"]; !reflect.DeepEqual(got, original[name]) {
			t.Errorf("%s: stored spec changed\ngot  %v\nwant %v", name, got, original[name])
		}
	}

	// The CRD, stripped of routes and of the preserve markers (as an old
	// CRD) and restored.
	crdKey := types.NamespacedName{Name: v1alpha1.EgressPolicyCRDName}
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
	strip := func(revision string) {
		t.Helper()
		u := crdObj()
		versions, _, _ := unstructured.NestedSlice(u.Object, "spec", "versions")
		v0 := versions[0].(map[string]any)
		for _, kind := range []string{"http", "https"} {
			unstructured.RemoveNestedField(v0, "schema", "openAPIV3Schema", "properties", "spec", "properties", "rules", "items", "properties", kind, "properties", "routes")
		}
		// A CRD from before revision 7 has no preserve markers: it
		// prunes what it does not know.
		unpreserve(v0)
		versions[0] = v0
		_ = unstructured.SetNestedSlice(u.Object, versions, "spec", "versions")
		a := u.GetAnnotations()
		a[v1alpha1.SchemaRevisionAnnotation] = revision
		u.SetAnnotations(a)
		if err := c.Update(ctx, u); err != nil {
			t.Fatal(err)
		}
		waitFor("routes pruned on read", func() (bool, string) { return !hasRoutes("a"), "" })
	}
	restore := func() {
		t.Helper()
		u := realCRD.DeepCopy()
		u.SetResourceVersion(crdObj().GetResourceVersion())
		if err := c.Update(ctx, u); err != nil {
			t.Fatal(err)
		}
		waitFor("routes served again", func() (bool, string) { return hasRoutes("guarded"), "" })
	}

	// boxe-controller as cmd/boxe-controller builds it.
	w, err := NewWatcher(cfg, "boxe.local", slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)), nil)
	if err != nil {
		t.Fatal(err)
	}
	w.Run(ctx)
	patch := func(ctx context.Context, r policy.PolicyRef, p []byte) error {
		_, err := dc.Resource(policyGVR).Namespace(r.Namespace).Patch(ctx, r.Name, types.JSONPatchType, p, metav1.PatchOptions{FieldManager: "boxe-controller"}, "status")
		return err
	}
	metrics := policystatus.NewMetrics(prometheus.NewRegistry())
	ctrl := &policystatus.Controller{
		Metrics: metrics, Log: slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)), Patch: patch,
		Source: func() (policystatus.Input, error) {
			st, err := w.PolicyState()
			return policystatus.Input{SchemaErr: st.SchemaErr, SentinelErr: st.SentinelErr, Policies: st.Policies, Specs: st.Specs, Invalid: st.Invalid}, err
		},
	}
	condition := func(name string) string {
		conds, _, _ := unstructured.NestedSlice(get(name).Object, "status", "conditions")
		b, _ := json.Marshal(conds)
		return string(b)
	}
	waitFor("conditions written", func() (bool, string) {
		ctrl.Sync(ctx)
		return condition("a") != "null" && condition("guarded") != "null", condition("a")
	})
	writes := func() float64 { return testutil.ToFloat64(metrics.Writes.WithLabelValues("ok")) }

	// The finding's reproduction, with the real controller: strip, sync,
	// restore. Once with the CRD's revision lowered (SchemaErr), once with
	// only the schema stripped, which the sentinel alone shows
	// (SentinelErr).
	for _, revision := range []string{"1", fmt.Sprint(v1alpha1.SchemaRevision)} {
		t.Run("controller, revision "+revision, func(t *testing.T) {
			condBefore, writesBefore := condition("a"), writes()
			strip(revision)
			waitFor("the controller sees the skew", func() (bool, string) {
				st, err := w.PolicyState()
				return err == nil && (st.SchemaErr != nil || st.SentinelErr != nil), fmt.Sprint(err)
			})
			for i := 0; i < 5; i++ {
				ctrl.Sync(ctx)
				time.Sleep(100 * time.Millisecond)
			}
			if got := writes(); got != writesBefore {
				t.Errorf("%v status writes under the stripped CRD", got-writesBefore)
			}
			if testutil.ToFloat64(metrics.SchemaOutdated)+testutil.ToFloat64(metrics.SentinelInvalid) == 0 {
				t.Errorf("no gauge reports the skew")
			}
			restore()
			specUnchanged("a")
			if got := condition("a"); got != condBefore {
				t.Errorf("condition changed across the window:\n%s\n%s", condBefore, got)
			}
			waitFor("trusted again", func() (bool, string) {
				ctrl.Sync(ctx)
				return testutil.ToFloat64(metrics.SchemaOutdated) == 0 && testutil.ToFloat64(metrics.SentinelInvalid) == 0, ""
			})
		})
	}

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

	// The guard alone, the controller's state check bypassed: under the
	// stripped CRD the API server decodes the policy pruned, the test op
	// fails (422) and nothing is stored. Merge and apply patches of status
	// in the same window store the policy pruned.
	t.Run("guard and the API server under the stripped CRD", func(t *testing.T) {
		strip("1")
		err := patch(ctx, policy.PolicyRef{Namespace: "team", Name: "guarded"}, guarded(original["guarded"]))
		if err == nil {
			t.Fatal("the guarded patch was accepted under the stripped CRD")
		}
		if code := statusCode(err); code != 422 {
			t.Errorf("failed test op: status %d (%v), want 422", code, err)
		}
		if _, err := res.Patch(ctx, "merged", types.MergePatchType, []byte(`{"status":{"observedGeneration":1}}`), metav1.PatchOptions{}, "status"); err != nil {
			t.Fatal(err)
		}
		force := true
		apply := []byte(`{"apiVersion":"boxe.samueltorres.github.io/v1alpha1","kind":"EgressPolicy","metadata":{"name":"applied","namespace":"team"},"status":{"observedGeneration":1}}`)
		if _, err := res.Patch(ctx, "applied", types.ApplyPatchType, apply, metav1.PatchOptions{FieldManager: "e2e-apply", Force: &force}, "status"); err != nil {
			t.Fatal(err)
		}
		restore()
		specUnchanged("guarded")
		// Pinned API server behaviour: these writes lost routes for good.
		for _, n := range []string{"merged", "applied"} {
			if hasRoutes(n) {
				t.Errorf("%s: routes survived a status write under the stripped CRD: the premise of the status write guard changed", n)
			}
		}
	})

	t.Run("guard under the current CRD", func(t *testing.T) {
		ref := policy.PolicyRef{Namespace: "team", Name: "guarded"}
		if err := patch(ctx, ref, guarded(get("guarded").Object["spec"])); err != nil {
			t.Fatalf("guarded patch with the served spec: %v", err)
		}
		stale := mustUnstructured(t, policyManifest("x")).Object["spec"].(map[string]any)
		stale["rules"].([]any)[0].(map[string]any)["http"].(map[string]any)["hosts"] = []any{"other.example.com"}
		err := patch(ctx, ref, guarded(stale))
		if err == nil {
			t.Fatal("a guarded patch with a stale spec was accepted")
		}
		if code := statusCode(err); code != 422 {
			t.Errorf("stale spec: status %d (%v), want 422", code, err)
		}
	})
}
