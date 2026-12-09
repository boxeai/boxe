package egress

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
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/policy"
	"github.com/boxeai/boxe/internal/policystatus"
)

// TestWatcherEnvtest runs the Watcher against a real kube-apiserver
// holding the generated CRDs: a policy holding a field this build does not
// know (written under a newer CRD) is rejected as Invalid and keeps denying
// its host, boxe-controller's status round over the same caches reports it,
// and once it is gone the other policy decides again.
func TestWatcherEnvtest(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a kube-apiserver")
	}
	// agent-sandbox's Sandbox, schemaless: the Watcher reads its metadata
	// only, and boxe-controller's PolicyState needs its cache synced.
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
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	const ns = "team"
	if err := c.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil {
		t.Fatal(err)
	}
	labels := map[string]string{"boxe.dev/profile": "x"}
	waitFor := func(what string, cond func() (bool, string)) {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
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

	w, err := NewWatcher(cfg, "boxe.local", slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)), nil)
	if err != nil {
		t.Fatal(err)
	}
	w.Run(ctx)

	// Before mutating the CRD, verify x-kubernetes-preserve-unknown-fields
	// keeps a misspelled field under the unmodified generated CRD so the
	// policy fails closed as Invalid rather than silently widening.
	typo := mustUnstructured(t, `
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: EgressPolicy
metadata: {name: typo, namespace: team}
spec:
  sandboxSelector: {matchLabels: {boxe.dev/profile: x}}
  rules:
  - https: {hosts: [typo.example.com], rotues: [{methods: [GET]}]}
`)
	if err := c.Create(ctx, typo); err != nil {
		t.Fatalf("creating policy with misspelled field: %v", err)
	}
	waitFor("the policy with a misspelled field is rejected and its host denied", func() (bool, string) {
		p, err := w.Policy(ns, labels)
		if err != nil {
			return false, err.Error()
		}
		rej := p.Rejections()
		d := p.DecideRequest(policy.Request{Input: policy.Input{Leg: policy.LegTLS, Host: "typo.example.com", Port: 443}, Method: "GET", Path: "/"})
		ok := len(rej) == 1 && rej[0].Policy.Name == "typo" && rej[0].Reason == v1alpha1.ReasonInvalid &&
			strings.Contains(rej[0].Message, "rotues") && d.Verdict == policy.Deny && d.Reason == policy.ReasonPolicyRejected
		return ok, fmt.Sprintf("%s, rejections %+v", fmt_(d, nil), rej)
	})
	if err := c.Delete(ctx, typo); err != nil {
		t.Fatal(err)
	}

	// A newer CRD: add a field this build does not know, and a policy
	// using it.
	crd := &unstructured.Unstructured{}
	crd.SetGroupVersionKind(apiextensionsv1.SchemeGroupVersion.WithKind("CustomResourceDefinition"))
	if err := c.Get(ctx, types.NamespacedName{Name: v1alpha1.EgressPolicyCRDName}, crd); err != nil {
		t.Fatal(err)
	}
	versions, _, _ := unstructured.NestedSlice(crd.Object, "spec", "versions")
	httpsProps := []string{"schema", "openAPIV3Schema", "properties", "spec", "properties", "rules", "items", "properties", "https", "properties"}
	v0 := versions[0].(map[string]any)
	if err := unstructured.SetNestedField(v0, map[string]any{"type": "boolean"}, append(httpsProps, "futureField")...); err != nil {
		t.Fatal(err)
	}
	versions[0] = v0
	if err := unstructured.SetNestedSlice(crd.Object, versions, "spec", "versions"); err != nil {
		t.Fatal(err)
	}
	if err := c.Update(ctx, crd); err != nil {
		t.Fatal(err)
	}
	waitFor("the newer CRD is served", func() (bool, string) {
		err := c.Create(ctx, mustUnstructured(t, `
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: EgressPolicy
metadata: {name: b, namespace: team}
spec:
  sandboxSelector: {matchLabels: {boxe.dev/profile: x}}
  rules:
  - https: {hosts: [api.example.com], futureField: true}
`))
		if err != nil {
			return false, err.Error()
		}
		// Until the API server serves the newer schema it prunes the field:
		// start again.
		got := mustUnstructured(t, `{apiVersion: boxe.boxeai.github.io/v1alpha1, kind: EgressPolicy}`)
		if err := c.Get(ctx, types.NamespacedName{Namespace: ns, Name: "b"}, got); err != nil {
			return false, err.Error()
		}
		rules, _, _ := unstructured.NestedSlice(got.Object, "spec", "rules")
		if _, kept, _ := unstructured.NestedBool(rules[0].(map[string]any), "https", "futureField"); kept {
			return true, ""
		}
		_ = c.Delete(ctx, got)
		waitGone := time.Now().Add(5 * time.Second)
		for time.Now().Before(waitGone) && c.Get(ctx, types.NamespacedName{Namespace: ns, Name: "b"}, got) == nil {
			time.Sleep(50 * time.Millisecond)
		}
		return false, "futureField pruned"
	})
	if err := c.Create(ctx, mustUnstructured(t, `
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: EgressPolicy
metadata: {name: a, namespace: team}
spec:
  sandboxSelector: {matchLabels: {boxe.dev/profile: x}}
  rules:
  - https: {hosts: [api.example.com], routes: [{methods: [GET], paths: [/ok]}]}
`)); err != nil {
		t.Fatal(err)
	}

	decide := func() (policy.Decision, error) {
		p, err := w.Policy(ns, labels)
		if err != nil {
			return policy.Decision{}, err
		}
		return p.DecideRequest(policy.Request{Input: policy.Input{Leg: policy.LegTLS, Host: "api.example.com", Port: 443}, Method: "GET", Path: "/ok"}), nil
	}
	waitFor("the policy with an unknown field is rejected and its host denied", func() (bool, string) {
		p, err := w.Policy(ns, labels)
		if err != nil {
			return false, err.Error()
		}
		rej := p.Rejections()
		d := p.DecideRequest(policy.Request{Input: policy.Input{Leg: policy.LegTLS, Host: "api.example.com", Port: 443}, Method: "GET", Path: "/ok"})
		ok := len(rej) == 1 && rej[0].Policy.Name == "b" && rej[0].Reason == v1alpha1.ReasonInvalid &&
			strings.Contains(rej[0].Message, "futureField") && d.Verdict == policy.Deny && d.Reason == policy.ReasonPolicyRejected
		return ok, fmt.Sprintf("%s, rejections %+v", fmt_(d, nil), rej)
	})

	// boxe-controller's status round over the same caches: b is
	// Invalid with the unknown field named, a is Accepted, and the
	// conditions are written to the status subresource.
	dc, err := dynamic.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctrl := &policystatus.Controller{
		Metrics: policystatus.NewMetrics(prometheus.NewRegistry()),
		Log:     slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)),
		Source: func() (policystatus.Input, error) {
			st, err := w.PolicyState()
			return policystatus.Input{Policies: st.Policies, Invalid: st.Invalid}, err
		},
		Patch: func(ctx context.Context, r policy.PolicyRef, patch []byte) error {
			_, err := dc.Resource(policyGVR).Namespace(r.Namespace).Patch(ctx, r.Name, types.JSONPatchType, patch, metav1.PatchOptions{}, "status")
			return err
		},
	}
	waitFor("conditions written", func() (bool, string) {
		ctrl.Sync(ctx)
		cond := func(name string) (string, string, string) {
			u, err := dc.Resource(policyGVR).Namespace(ns).Get(ctx, name, metav1.GetOptions{})
			if err != nil {
				return "", "", err.Error()
			}
			conds, _, _ := unstructured.NestedSlice(u.Object, "status", "conditions")
			if len(conds) != 1 {
				return "", "", fmt.Sprint(conds)
			}
			c := conds[0].(map[string]any)
			return fmt.Sprint(c["status"]), fmt.Sprint(c["reason"]), fmt.Sprint(c["message"])
		}
		as, ar, _ := cond("a")
		bs, br, bm := cond("b")
		return as == "True" && ar == "Accepted" && bs == "False" && br == "Invalid" && strings.Contains(bm, "futureField"),
			fmt.Sprintf("a %s/%s, b %s/%s %s", as, ar, bs, br, bm)
	})

	if err := c.Delete(ctx, mustUnstructured(t, `{apiVersion: boxe.boxeai.github.io/v1alpha1, kind: EgressPolicy, metadata: {name: b, namespace: team}}`)); err != nil {
		t.Fatal(err)
	}
	waitFor("allowed once the policy with an unknown field is gone", func() (bool, string) {
		d, err := decide()
		return err == nil && d.Verdict == policy.Inspect, fmt_(d, err)
	})
}

func mustUnstructured(t *testing.T, manifest string) *unstructured.Unstructured {
	t.Helper()
	u := &unstructured.Unstructured{}
	if err := yaml.Unmarshal([]byte(manifest), &u.Object); err != nil {
		t.Fatal(err)
	}
	return u
}

func fmt_(d policy.Decision, err error) string {
	if err != nil {
		return err.Error()
	}
	return d.Verdict.String() + "/" + string(d.Reason)
}

func ptrTrue() *bool { b := true; return &b }
