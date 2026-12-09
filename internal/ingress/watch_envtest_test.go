package ingress

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/ingresspolicy"
)

// TestWatcherEnvtest runs boxe-ingress's Watcher against a real
// kube-apiserver holding the generated CRDs, one of them extended with a
// field this build does not know: a policy that sets it is refused
// (ingress_policy_invalid) and admits nobody, while the others are decided
// as written.
func TestWatcherEnvtest(t *testing.T) {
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
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := c.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: teamNS}}); err != nil {
		t.Fatal(err)
	}
	for _, u := range []*unstructured.Unstructured{narrowPolicy(t), fromPolicy(t)} {
		u.SetUID("")
		u.SetResourceVersion("")
		if err := c.Create(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	waitFor := func(what string, cond func() (bool, string)) {
		t.Helper()
		until(t, 60*time.Second, what, cond)
	}
	served := func(name string) *unstructured.Unstructured {
		t.Helper()
		u := mustObj(t, "{}")
		u.SetGroupVersionKind(v1alpha1.GroupVersion.WithKind("IngressPolicy"))
		if err := c.Get(ctx, types.NamespacedName{Namespace: teamNS, Name: name}, u); err != nil {
			t.Fatal(err)
		}
		return u
	}

	// A newer CRD: a field this build does not know, and a policy that
	// sets it.
	crd := &unstructured.Unstructured{}
	crd.SetGroupVersionKind(schema.GroupVersionKind{Group: "apiextensions.k8s.io", Version: "v1", Kind: "CustomResourceDefinition"})
	if err := c.Get(ctx, types.NamespacedName{Name: v1alpha1.IngressPolicyCRDName}, crd); err != nil {
		t.Fatal(err)
	}
	versions, _, _ := unstructured.NestedSlice(crd.Object, "spec", "versions")
	v0 := versions[0].(map[string]any)
	if err := unstructured.SetNestedField(v0, map[string]any{"type": "string"},
		"schema", "openAPIV3Schema", "properties", "spec", "properties", "futureField"); err != nil {
		t.Fatal(err)
	}
	versions[0] = v0
	if err := unstructured.SetNestedSlice(crd.Object, versions, "spec", "versions"); err != nil {
		t.Fatal(err)
	}
	if err := c.Update(ctx, crd); err != nil {
		t.Fatal(err)
	}
	u := narrowPolicy(t)
	u.SetName("future")
	u.SetUID("")
	u.SetResourceVersion("")
	u.Object["spec"].(map[string]any)["sandboxSelector"] = map[string]any{"matchLabels": map[string]any{"boxe.dev/profile": "coding"}}
	u.Object["spec"].(map[string]any)["futureField"] = "x"
	waitFor("the newer CRD in effect", func() (bool, string) {
		err := c.Create(ctx, u.DeepCopy())
		if err != nil {
			return false, err.Error()
		}
		_, ok, _ := unstructured.NestedString(served("future").Object, "spec", "futureField")
		if !ok {
			_ = c.Delete(ctx, served("future"))
			waitGone := time.Now().Add(5 * time.Second)
			for time.Now().Before(waitGone) && c.Get(ctx, types.NamespacedName{Namespace: teamNS, Name: "future"}, mustObj(t, `{"apiVersion": "boxe.boxeai.github.io/v1alpha1", "kind": "IngressPolicy"}`)) == nil {
				time.Sleep(50 * time.Millisecond)
			}
		}
		return ok, "futureField pruned"
	})

	w, err := NewWatcher(cfg, td, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
	if err != nil {
		t.Fatal(err)
	}
	// The IngressPolicy side only: no Sandbox CRD here.
	runPolicies(ctx, w)
	waitFor("the policy with an unknown field refused, nobody admitted", func() (bool, string) {
		svc, sbx, err := decide(w)
		return err == nil && !svc.Allowed && svc.Reason == ingresspolicy.ReasonPolicyInvalid && !sbx.Allowed, fmt.Sprintf("%+v %+v %v", svc, sbx, err)
	})
	pols, err := w.Policies(teamNS)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range pols {
		if p.Name == "narrow" && p.Spec.SandboxSelector.MatchLabels["boxe.dev/profile"] != "other" {
			t.Fatalf("narrow decided without its matchLabels: %+v", p.Spec.SandboxSelector)
		}
	}
}
