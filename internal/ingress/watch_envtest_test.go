package ingress

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/ingresspolicy"
	"github.com/samueltorres/boxe/internal/policyschema"
)

// TestWatcherIngressCRDSkewGuard runs boxe-ingress's Watcher against a real
// kube-apiserver holding the generated CRDs and the IngressPolicy schema
// sentinel, and checks the CRD skew guard (P5.7, as
// internal/egress TestWatcherCRDSkewGuard does for EgressPolicy):
//
//   - with the sentinel deleted nothing is decided, and re-created it is;
//   - with the IngressPolicy CRD stripped of spec.sandboxSelector.matchLabels
//     (the API server then serves every policy selecting every Sandbox of its
//     namespace) the watch is re-opened, its LIST refused and nothing
//     decided; restored, the watch is re-opened again and the policy is
//     decided as written;
//   - under a CRD holding a field this build does not know, a policy that
//     sets it is refused (ingress_policy_invalid) and admits nobody.
func TestWatcherIngressCRDSkewGuard(t *testing.T) {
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
	for _, ns := range []string{v1alpha1.IngressSchemaSentinelNamespace, teamNS} {
		if err := c.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil {
			t.Fatal(err)
		}
	}
	manifest, err := os.ReadFile("../../deploy/charts/boxe/templates/ingress-schema-sentinel.yaml")
	if err != nil {
		t.Fatal(err)
	}
	createSentinel := func() {
		t.Helper()
		if err := c.Create(ctx, mustObj(t, string(manifest)), client.FieldValidation("Strict")); err != nil {
			t.Fatal(err)
		}
	}
	createSentinel()
	for _, u := range []*unstructured.Unstructured{narrowPolicy(t), fromPolicy(t)} {
		u.SetUID("")
		u.SetResourceVersion("")
		if err := c.Create(ctx, u); err != nil {
			t.Fatal(err)
		}
	}

	w, err := NewWatcher(cfg, td, slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)))
	if err != nil {
		t.Fatal(err)
	}
	// The IngressPolicy side only: no Sandbox CRD here.
	w.pol.Run(ctx)
	waitFor := func(what string, cond func() (bool, string)) {
		t.Helper()
		until(t, 60*time.Second, what, cond)
	}
	waitFor("policies enforced", func() (bool, string) { return enforced(w) })

	t.Run("sentinel deleted", func(t *testing.T) {
		s := mustObj(t, string(manifest))
		if err := c.Delete(ctx, s); err != nil {
			t.Fatal(err)
		}
		waitFor("untrusted without the sentinel", func() (bool, string) { return untrusted(w) })
		createSentinel()
		waitFor("enforced once the sentinel is back", func() (bool, string) { return enforced(w) })
	})

	crdKey := types.NamespacedName{Name: v1alpha1.IngressPolicyCRDName}
	crdObj := func() *unstructured.Unstructured {
		t.Helper()
		u := &unstructured.Unstructured{}
		u.SetGroupVersionKind(policyschema.CRDGVR.GroupVersion().WithKind("CustomResourceDefinition"))
		if err := c.Get(ctx, crdKey, u); err != nil {
			t.Fatal(err)
		}
		return u
	}
	realCRD := crdObj()
	update := func(edit func(spec map[string]any)) {
		t.Helper()
		u := crdObj()
		versions, _, _ := unstructured.NestedSlice(u.Object, "spec", "versions")
		v0 := versions[0].(map[string]any)
		spec, _, _ := unstructured.NestedMap(v0, "schema", "openAPIV3Schema", "properties", "spec")
		edit(spec)
		if err := unstructured.SetNestedMap(v0, spec, "schema", "openAPIV3Schema", "properties", "spec"); err != nil {
			t.Fatal(err)
		}
		versions[0] = v0
		_ = unstructured.SetNestedSlice(u.Object, versions, "spec", "versions")
		if err := c.Update(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	restore := func() {
		t.Helper()
		u := realCRD.DeepCopy()
		u.SetResourceVersion(crdObj().GetResourceVersion())
		if err := c.Update(ctx, u); err != nil {
			t.Fatal(err)
		}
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

	// D82: stripped of matchLabels but not of its preserve markers, the CRD
	// prunes nothing. The sentinel and its canaries are served intact,
	// policies are still decided, and narrow keeps its matchLabels, on
	// read and across a write.
	t.Run("matchLabels stripped, markers kept", func(t *testing.T) {
		opened := w.pol.Opened()
		update(func(spec map[string]any) {
			unstructured.RemoveNestedField(spec, "properties", "sandboxSelector", "properties", "matchLabels")
		})
		waitFor("the stripped CRD's watch re-opened and trusted", func() (bool, string) {
			if w.pol.Opened() <= opened {
				return false, "not re-opened"
			}
			return enforced(w)
		})
		u := served("narrow")
		u.SetLabels(map[string]string{"touched": "yes"})
		if err := c.Update(ctx, u); err != nil {
			t.Fatal(err)
		}
		staysEnforced := time.Now().Add(3 * time.Second)
		for time.Now().Before(staysEnforced) {
			if ok, last := enforced(w); !ok {
				t.Fatalf("not enforced under the stripped CRD with its markers: %s", last)
			}
			time.Sleep(100 * time.Millisecond)
		}
		if got, _, _ := unstructured.NestedString(served("narrow").Object, "spec", "sandboxSelector", "matchLabels", "boxe.dev/profile"); got != "other" {
			t.Fatalf("narrow's matchLabels pruned under the stripped CRD with its markers: %q", got)
		}
		restore()
		waitFor("enforced after the restore", func() (bool, string) { return enforced(w) })
	})

	t.Run("matchLabels stripped", func(t *testing.T) {
		opened := w.pol.Opened()
		update(func(spec map[string]any) {
			unstructured.RemoveNestedField(spec, "properties", "sandboxSelector", "properties", "matchLabels")
			// A CRD from before D82 has no preserve markers.
			unpreserve(spec)
		})
		waitFor("matchLabels pruned on read", func() (bool, string) {
			_, ok, _ := unstructured.NestedMap(served("narrow").Object, "spec", "sandboxSelector", "matchLabels")
			return !ok, ""
		})
		// The premise: decided from what is now served, narrow would admit
		// the runner to alice-1.
		pruned := ingresspolicy.Decide(ingresspolicy.Input{Policies: []*v1alpha1.IngressPolicy{ConvertPolicy(served("narrow"))},
			Target: ingresspolicy.Target{Namespace: teamNS, Name: "coding-x", UID: "sbx-a", Labels: map[string]string{"boxe.dev/profile": "coding"}},
			Port:   8080, Caller: ingresspolicy.Caller{Service: &ingresspolicy.Service{SPIFFEID: runnerID}}})
		if !pruned.Allowed {
			t.Fatalf("the served, pruned policy does not admit the runner (%+v): the test shows nothing", pruned)
		}
		waitFor("untrusted under the stripped CRD", func() (bool, string) {
			ok, last := untrusted(w)
			return ok && errors.Is(w.PoliciesReady(), policyschema.ErrIngressSentinel), last
		})
		if w.pol.Opened() <= opened {
			t.Fatalf("IngressPolicy watch not re-opened after the CRD changed (%d)", w.pol.Opened())
		}
		// However long: the pruned LISTs are never trusted.
		staysUntrusted(t, w, 3*time.Second, "stripped CRD")
		restore()
		waitFor("enforced again after the restore", func() (bool, string) { return enforced(w) })
		pols, err := w.Policies(teamNS)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range pols {
			if p.Name == "narrow" && p.Spec.SandboxSelector.MatchLabels["boxe.dev/profile"] != "other" {
				t.Fatalf("narrow decided without its matchLabels: %+v", p.Spec.SandboxSelector)
			}
		}
	})

	t.Run("unknown field refused", func(t *testing.T) {
		update(func(spec map[string]any) {
			_ = unstructured.SetNestedField(spec, map[string]any{"type": "string"}, "properties", "futureField")
		})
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
				for time.Now().Before(waitGone) && c.Get(ctx, types.NamespacedName{Namespace: teamNS, Name: "future"}, mustObj(t, `{"apiVersion": "boxe.samueltorres.github.io/v1alpha1", "kind": "IngressPolicy"}`)) == nil {
					time.Sleep(50 * time.Millisecond)
				}
			}
			return ok, "futureField pruned"
		})
		waitFor("the policy with an unknown field refused, nobody admitted", func() (bool, string) {
			svc, sbx, err := decide(w)
			return err == nil && !svc.Allowed && svc.Reason == ingresspolicy.ReasonPolicyInvalid && !sbx.Allowed, fmt.Sprintf("%+v %+v %v", svc, sbx, err)
		})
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
