package egress

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/samueltorres/boxe/api/v1alpha1"
)

// TestNonPruningUnderSkew is D82's proof (verification 1 and 2), adapted
// from TestStatusWritesUnderSkew: with the non-pruning schema (revision 7),
// an API server whose EgressPolicy CRD no longer knows routes, but keeps
// the preserve markers, stores every write without pruning them. The same
// CRD with the marker missing on one nested node prunes there again, which
// is why every object node under spec carries it (TestCRDNonPruning).
func TestNonPruningUnderSkew(t *testing.T) {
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
	res := dc.Resource(policyGVR).Namespace("team")
	get := func(name string) *unstructured.Unstructured {
		t.Helper()
		u, err := res.Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	specBytes := func(u *unstructured.Unstructured) string {
		t.Helper()
		b, err := json.Marshal(u.Object["spec"])
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	routesOf := func(name string) (http, https bool) {
		rules, _, _ := unstructured.NestedSlice(get(name).Object, "spec", "rules")
		_, http, _ = unstructured.NestedSlice(rules[0].(map[string]any), "http", "routes")
		_, https, _ = unstructured.NestedSlice(rules[1].(map[string]any), "https", "routes")
		return http, https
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
	// Audit as enforcementMode is refused only by the stripped CRD: a
	// dry-run create shows which schema the API server serves.
	auditRefused := func() bool {
		p := mustUnstructured(t, policyManifest("probe"))
		_ = unstructured.SetNestedField(p.Object, "Audit", "spec", "enforcementMode")
		err := c.Create(ctx, p, client.DryRunAll)
		return apierrors.IsInvalid(err)
	}
	ruleProps := []string{"schema", "openAPIV3Schema", "properties", "spec", "properties", "rules", "items", "properties"}
	// strip serves a CRD without routes on http and https rules, its
	// markers kept, except at the nodes named in unmark (paths below the
	// rule item, such as "https").
	strip := func(unmark ...string) {
		t.Helper()
		u := crdObj()
		versions, _, _ := unstructured.NestedSlice(u.Object, "spec", "versions")
		v0 := versions[0].(map[string]any)
		for _, kind := range []string{"http", "https"} {
			unstructured.RemoveNestedField(v0, append(ruleProps, kind, "properties", "routes")...)
		}
		for _, n := range unmark {
			path := append([]string{}, ruleProps...)
			for i, seg := range strings.Split(n, ".") {
				if i > 0 {
					path = append(path, "properties")
				}
				path = append(path, seg)
			}
			if _, ok, _ := unstructured.NestedBool(v0, append(path, "x-kubernetes-preserve-unknown-fields")...); !ok {
				t.Fatalf("%s carries no preserve marker", n)
			}
			unstructured.RemoveNestedField(v0, append(path, "x-kubernetes-preserve-unknown-fields")...)
		}
		_ = unstructured.SetNestedStringSlice(v0, []string{"Enforce"}, "schema", "openAPIV3Schema", "properties", "spec", "properties", "enforcementMode", "enum")
		versions[0] = v0
		_ = unstructured.SetNestedSlice(u.Object, versions, "spec", "versions")
		if err := c.Update(ctx, u); err != nil {
			t.Fatal(err)
		}
		waitFor("the stripped CRD is served", func() (bool, string) { return auditRefused(), "" })
	}
	restore := func() {
		t.Helper()
		u := realCRD.DeepCopy()
		u.SetResourceVersion(crdObj().GetResourceVersion())
		if err := c.Update(ctx, u); err != nil {
			t.Fatal(err)
		}
		waitFor("the current CRD is served", func() (bool, string) { return !auditRefused(), "" })
	}
	// writes are every kind of write a third party makes in a skew window:
	// a label (metadata merge patch), a merge patch and an apply patch of
	// status, and a read-modify-write update of the whole object.
	writes := func(name string) {
		t.Helper()
		if _, err := res.Patch(ctx, name, types.MergePatchType, []byte(`{"metadata":{"labels":{"touched":"yes"}}}`), metav1.PatchOptions{}); err != nil {
			t.Fatal(err)
		}
		if _, err := res.Patch(ctx, name, types.MergePatchType, []byte(`{"status":{"observedGeneration":1}}`), metav1.PatchOptions{}, "status"); err != nil {
			t.Fatal(err)
		}
		force := true
		apply := fmt.Appendf(nil, `{"apiVersion":"boxe.samueltorres.github.io/v1alpha1","kind":"EgressPolicy","metadata":{"name":%q,"namespace":"team"},"status":{"observedGeneration":2}}`, name)
		if _, err := res.Patch(ctx, name, types.ApplyPatchType, apply, metav1.PatchOptions{FieldManager: "third-party", Force: &force}, "status"); err != nil {
			t.Fatal(err)
		}
		u := get(name)
		u.SetAnnotations(map[string]string{"edited": "yes"})
		if _, err := res.Update(ctx, u, metav1.UpdateOptions{}); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("markers kept: nothing is pruned", func(t *testing.T) {
		if err := c.Create(ctx, mustUnstructured(t, policyManifest("kept"))); err != nil {
			t.Fatal(err)
		}
		before := specBytes(get("kept"))
		strip()
		if http, https := routesOf("kept"); !http || !https {
			t.Errorf("routes pruned on read from storage under the stripped CRD (http %v, https %v)", http, https)
		}
		writes("kept")
		if got := specBytes(get("kept")); got != before {
			t.Errorf("spec changed by writes under the stripped CRD\ngot  %s\nwant %s", got, before)
		}
		restore()
		if got := specBytes(get("kept")); got != before {
			t.Errorf("stored spec not byte-equal after the restore\ngot  %s\nwant %s", got, before)
		}
	})

	t.Run("marker missing on one nested node: pruning resumes there", func(t *testing.T) {
		if err := c.Create(ctx, mustUnstructured(t, policyManifest("unmarked"))); err != nil {
			t.Fatal(err)
		}
		strip("https")
		waitFor("https routes pruned on read", func() (bool, string) {
			_, https := routesOf("unmarked")
			return !https, ""
		})
		writes("unmarked")
		restore()
		http, https := routesOf("unmarked")
		if !http {
			t.Error("http routes, under a marked node, were pruned")
		}
		if https {
			t.Error("https routes, under the unmarked node, survived: the premise of the generator test changed")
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
