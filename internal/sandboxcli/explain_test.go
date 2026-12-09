package sandboxcli

import (
	"context"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/policy"
)

func TestResolveSandboxPoliciesFromStatus(t *testing.T) {
	st := readyStatus(t)
	o := standard(t)
	o.dyn = append(o.dyn, boxeObj(t, st))
	w := newWorld(t, o)
	c := &Clients{Kube: w.kube, Dynamic: w.dyn, Namespace: testNS}

	// Empty namespace falls back to c.Namespace.
	sp, err := ResolveSandboxPolicies(context.Background(), c, "", testClaim)
	if err != nil {
		t.Fatalf("ResolveSandboxPolicies: %v", err)
	}
	if sp.Namespace != testNS {
		t.Fatalf("namespace = %q, want %q", sp.Namespace, testNS)
	}
	if sp.Labels["boxe.dev/profile"] != "coding" || sp.Labels["boxe.dev/sandbox"] != testClaim {
		t.Fatalf("labels = %v", sp.Labels)
	}
	if len(sp.Policies) != 1 || sp.Policies[0].Name != "coding" {
		t.Fatalf("policies = %v", sp.Policies)
	}
	if len(sp.Invalid) != 0 {
		t.Fatalf("invalid = %v", sp.Invalid)
	}
}

func TestResolveSandboxPoliciesFallbacksAndInvalid(t *testing.T) {
	t.Run("fallback to bound pod labels", func(t *testing.T) {
		sb := boxeObj(t, v1alpha1.SandboxStatus{Pod: sbxName})
		pol := toU(t, egressPol("coding", coding(), nil), v1alpha1.GroupVersion.String(), "EgressPolicy")
		w := newWorld(t, worldOpts{
			dyn:  []runtime.Object{sb, pol},
			kube: []runtime.Object{boundPodObj()},
		})
		c := &Clients{Kube: w.kube, Dynamic: w.dyn, Namespace: testNS}

		sp, err := ResolveSandboxPolicies(context.Background(), c, testNS, testClaim)
		if err != nil {
			t.Fatalf("ResolveSandboxPolicies: %v", err)
		}
		if sp.Labels["boxe.dev/profile"] != "coding" || sp.Labels["boxe.dev/sandbox"] != testClaim {
			t.Fatalf("labels = %v", sp.Labels)
		}
		if _, hasNonBoxe := sp.Labels["app"]; hasNonBoxe {
			t.Fatalf("non-boxe.dev/ label leaked: %v", sp.Labels)
		}
	})

	t.Run("fallback to SandboxClass labels", func(t *testing.T) {
		sb := boxeObj(t, v1alpha1.SandboxStatus{})
		pol := toU(t, egressPol("coding", coding(), nil), v1alpha1.GroupVersion.String(), "EgressPolicy")
		w := newWorld(t, worldOpts{
			dyn: []runtime.Object{sb, classObj("coding", "coding"), pol},
		})
		c := &Clients{Kube: w.kube, Dynamic: w.dyn, Namespace: testNS}

		sp, err := ResolveSandboxPolicies(context.Background(), c, testNS, testClaim)
		if err != nil {
			t.Fatalf("ResolveSandboxPolicies: %v", err)
		}
		if sp.Labels["boxe.dev/class"] != "coding" || sp.Labels["boxe.dev/profile"] != "coding" || sp.Labels["boxe.dev/sandbox"] != testClaim {
			t.Fatalf("labels = %v", sp.Labels)
		}
	})

	t.Run("fails closed when labels and class are unavailable", func(t *testing.T) {
		sb := boxeObj(t, v1alpha1.SandboxStatus{})
		w := newWorld(t, worldOpts{dyn: []runtime.Object{sb}})
		c := &Clients{Kube: w.kube, Dynamic: w.dyn, Namespace: testNS}

		_, err := ResolveSandboxPolicies(context.Background(), c, testNS, testClaim)
		if err == nil || !strings.Contains(err.Error(), "no reported labels") {
			t.Fatalf("want fail-closed error, got %v", err)
		}
	})

	t.Run("unknown field on cluster policy recorded in Invalid", func(t *testing.T) {
		sb := boxeObj(t, v1alpha1.SandboxStatus{Labels: map[string]string{"boxe.dev/class": "coding"}})
		badPol := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": v1alpha1.GroupVersion.String(),
			"kind":       "EgressPolicy",
			"metadata":   map[string]any{"name": "bad", "namespace": testNS},
			"spec": map[string]any{
				"sandboxSelector": map[string]any{"matchLabels": map[string]any{"boxe.dev/class": "coding"}},
				"rules": []any{map[string]any{
					"https": map[string]any{
						"hosts":      []any{"bad.example.com"},
						"extraField": true,
					},
				}},
			},
		}}
		w := newWorld(t, worldOpts{dyn: []runtime.Object{sb, badPol}})
		c := &Clients{Kube: w.kube, Dynamic: w.dyn, Namespace: testNS}

		sp, err := ResolveSandboxPolicies(context.Background(), c, testNS, testClaim)
		if err != nil {
			t.Fatalf("ResolveSandboxPolicies: %v", err)
		}
		ref := policy.PolicyRef{Namespace: testNS, Name: "bad"}
		if len(sp.Invalid[ref]) == 0 {
			t.Fatalf("expected invalid problems for %s, got %v", ref, sp.Invalid)
		}
	})

	t.Run("missing Sandbox returns clear error", func(t *testing.T) {
		w := newWorld(t, worldOpts{})
		c := &Clients{Kube: w.kube, Dynamic: w.dyn, Namespace: testNS}
		_, err := ResolveSandboxPolicies(context.Background(), c, testNS, "missing")
		if err == nil || !strings.Contains(err.Error(), `no Sandbox "missing"`) {
			t.Fatalf("missing Sandbox: got %v", err)
		}
	})
}
