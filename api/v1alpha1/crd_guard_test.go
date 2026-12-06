package v1alpha1_test

import (
	"bytes"
	"context"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"

	"github.com/samueltorres/boxe/api/v1alpha1"
)

// manifestObjects reads every object of a multi-document manifest.
func manifestObjects(t *testing.T, file string) []*unstructured.Unstructured {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var out []*unstructured.Unstructured
	for _, doc := range bytes.Split(b, []byte("\n---\n")) {
		u := &unstructured.Unstructured{}
		if err := yaml.Unmarshal(doc, &u.Object); err != nil {
			t.Fatal(err)
		}
		if len(u.Object) > 0 {
			out = append(out, u)
		}
	}
	return out
}

// TestCRDRevisionGuard: with
// deploy/charts/boxe/templates/boxe-crd-guard.yaml installed, an update of the EgressPolicy
// CRD that lowers its schema revision, removes it or makes it unreadable is
// refused, an older, pruning CRD manifest among them; an upgrade, a
// same-revision re-apply and a fresh install pass.
func TestCRDRevisionGuard(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a kube-apiserver")
	}
	env := &envtest.Environment{CRDDirectoryPaths: []string{"../../deploy/charts/boxe/crds"}, ErrorIfCRDPathMissing: true}
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		dir, err := envtest.SetupEnvtestDefaultBinaryAssetsDirectory()
		if err != nil {
			t.Fatal(err)
		}
		env.BinaryAssetsDirectory, env.DownloadBinaryAssets, env.DownloadBinaryAssetsVersion = dir, true, "v"+envtestVersion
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
	ctx := context.Background()

	crdFile := "../../deploy/charts/boxe/crds/boxe.samueltorres.github.io_egresspolicies.yaml"
	current := func() *unstructured.Unstructured { return manifestObjects(t, crdFile)[0] }
	// older is the CRD as it was at revision rev: no preserve markers, and,
	// below revision 2, no routes.
	older := func(rev int) *unstructured.Unstructured {
		u := current()
		var strip func(v any)
		strip = func(v any) {
			switch n := v.(type) {
			case map[string]any:
				delete(n, "x-kubernetes-preserve-unknown-fields")
				for _, c := range n {
					strip(c)
				}
			case []any:
				for _, c := range n {
					strip(c)
				}
			}
		}
		strip(u.Object["spec"])
		if rev < 2 {
			versions, _, _ := unstructured.NestedSlice(u.Object, "spec", "versions")
			v0 := versions[0].(map[string]any)
			for _, kind := range []string{"http", "https"} {
				unstructured.RemoveNestedField(v0, "schema", "openAPIV3Schema", "properties", "spec", "properties", "rules", "items", "properties", kind, "properties", "routes")
			}
			_ = unstructured.SetNestedSlice(u.Object, versions, "spec", "versions")
		}
		a := u.GetAnnotations()
		a[v1alpha1.SchemaRevisionAnnotation] = strconv.Itoa(rev)
		u.SetAnnotations(a)
		return u
	}
	stored := func() *unstructured.Unstructured {
		t.Helper()
		u := current()
		if err := c.Get(ctx, types.NamespacedName{Name: v1alpha1.EgressPolicyCRDName}, u); err != nil {
			t.Fatal(err)
		}
		return u
	}
	// apply is a server-side apply of the CRD, as kubectl apply
	// --server-side --force-conflicts does.
	apply := func(u *unstructured.Unstructured) error {
		u = u.DeepCopy()
		u.SetResourceVersion("")
		return c.Apply(ctx, client.ApplyConfigurationFromUnstructured(u), client.FieldOwner("e2e"), client.ForceOwnership)
	}
	// annotate is a read-modify-write of the annotation, as kubectl
	// annotate does (value "" removes it).
	annotate := func(value string) error {
		return retry.RetryOnConflict(retry.DefaultRetry, func() error {
			u := stored()
			a := u.GetAnnotations()
			if value == "" {
				delete(a, v1alpha1.SchemaRevisionAnnotation)
			} else {
				a[v1alpha1.SchemaRevisionAnnotation] = value
			}
			u.SetAnnotations(a)
			return c.Update(ctx, u)
		})
	}
	revision := func() string { return stored().GetAnnotations()[v1alpha1.SchemaRevisionAnnotation] }
	refused := func(t *testing.T, what string, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s: accepted, want refused by boxe-crd-revision", what)
		}
		if !apierrors.IsForbidden(err) && !apierrors.IsInvalid(err) || !strings.Contains(err.Error(), "boxe-crd-revision") {
			t.Fatalf("%s: %v, want refused by boxe-crd-revision", what, err)
		}
		if got := revision(); got != strconv.Itoa(v1alpha1.SchemaRevision) {
			t.Fatalf("%s: stored revision %q after the refusal", what, got)
		}
	}

	// An install from before revision 7 is upgraded under the guard.
	if err := apply(older(6)); err != nil {
		t.Fatal(err)
	}
	for _, u := range manifestObjects(t, "../../deploy/charts/boxe/templates/boxe-crd-guard.yaml") {
		if err := c.Create(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	// The guard is active once it refuses a downgrade; until then the
	// probe may pass, and the current CRD is applied again.
	if err := apply(current()); err != nil {
		t.Fatalf("upgrading from revision 6: %v", err)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		err := annotate("6")
		if err != nil {
			refused(t, "the first downgrade", err)
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the guard never refused a downgrade")
		}
		if err := apply(current()); err != nil {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}

	t.Run("an older CRD manifest is refused", func(t *testing.T) {
		for _, rev := range []int{1, 4, 5, 6} {
			refused(t, "applying revision "+strconv.Itoa(rev), apply(older(rev)))
		}
	})
	t.Run("the annotation lowered, removed or unreadable is refused", func(t *testing.T) {
		for _, v := range []string{"6", "0", "", "seven", "-7", "07x"} {
			refused(t, "annotation "+strconv.Quote(v), annotate(v))
		}
	})
	t.Run("a same-revision re-apply passes", func(t *testing.T) {
		if err := apply(current()); err != nil {
			t.Fatal(err)
		}
		if err := annotate(strconv.Itoa(v1alpha1.SchemaRevision)); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("a same-revision CRD stripped of a field passes", func(t *testing.T) {
		// The guard reads the revision only (C's schema-diff half was
		// rejected): a hand-stripped CRD at the current revision is the
		// residual the sentinel's canaries cover.
		u := current()
		versions, _, _ := unstructured.NestedSlice(u.Object, "spec", "versions")
		v0 := versions[0].(map[string]any)
		unstructured.RemoveNestedField(v0, "schema", "openAPIV3Schema", "properties", "spec", "properties", "rules", "items", "properties", "https", "properties", "routes")
		_ = unstructured.SetNestedSlice(u.Object, versions, "spec", "versions")
		if err := apply(u); err != nil {
			t.Fatal(err)
		}
		if err := apply(current()); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("a fresh install passes", func(t *testing.T) {
		if err := c.Delete(ctx, stored()); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(30 * time.Second)
		for {
			u := current()
			err := c.Get(ctx, types.NamespacedName{Name: v1alpha1.EgressPolicyCRDName}, u)
			if apierrors.IsNotFound(err) {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("the CRD is not deleted: %v", err)
			}
			time.Sleep(100 * time.Millisecond)
		}
		if err := c.Create(ctx, current()); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("an upgrade passes, and then the older revision is refused", func(t *testing.T) {
		next := strconv.Itoa(v1alpha1.SchemaRevision + 1)
		if err := annotate(next); err != nil {
			t.Fatal(err)
		}
		if err := apply(current()); err == nil || !strings.Contains(err.Error(), "boxe-crd-revision") {
			t.Fatalf("applying revision %d over %s: %v, want refused", v1alpha1.SchemaRevision, next, err)
		}
	})
}
