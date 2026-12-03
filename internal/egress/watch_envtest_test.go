package egress

import (
	"bytes"

	"context"
	"errors"
	"fmt"
	"github.com/prometheus/client_golang/prometheus"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/policy"
	"github.com/samueltorres/boxe/internal/policyschema"
	"github.com/samueltorres/boxe/internal/policystatus"
)

// TestWatcherCRDSkewGuard runs the Watcher against a real kube-apiserver
// holding the generated CRDs and checks the CRD skew guard: policies are
// undeterminable (ErrPolicyUnknown) while the EgressPolicy CRD's schema
// revision is older, missing or unreadable, and decided again once it is
// current; and a policy holding a field this build does not know (written
// under a newer CRD) is rejected as Invalid and keeps denying its host.
func TestWatcherCRDSkewGuard(t *testing.T) {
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

	// The schema sentinel, as the install manifests create it (D80).
	if err := c.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: v1alpha1.SchemaSentinelNamespace}}); err != nil {
		t.Fatal(err)
	}
	sentinelManifest, err := os.ReadFile("../../deploy/charts/boxe/templates/schema-sentinel.yaml")
	if err != nil {
		t.Fatal(err)
	}
	createSentinel := func() {
		t.Helper()
		u := mustUnstructured(t, string(sentinelManifest))
		if err := c.Create(ctx, u, client.FieldValidation("Strict")); err != nil {
			t.Fatal(err)
		}
	}
	createSentinel()

	w, err := NewWatcher(cfg, "boxe.local", slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)), nil)
	if err != nil {
		t.Fatal(err)
	}
	w.Run(ctx)

	const ns = "team"
	if err := c.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}); err != nil {
		t.Fatal(err)
	}
	labels := map[string]string{"boxe.dev/profile": "x"}
	create := func(manifest string) {
		t.Helper()
		u := &unstructured.Unstructured{}
		if err := yaml.Unmarshal([]byte(manifest), &u.Object); err != nil {
			t.Fatal(err)
		}
		if err := c.Create(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	create(`
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: EgressPolicy
metadata: {name: a, namespace: team}
spec:
  sandboxSelector: {matchLabels: {boxe.dev/profile: x}}
  rules:
  - https: {hosts: [api.example.com], routes: [{methods: [GET], paths: [/ok]}]}
`)
	decide := func() (policy.Decision, error) {
		p, err := w.Policy(ns, labels)
		if err != nil {
			return policy.Decision{}, err
		}
		return p.DecideRequest(policy.Request{Input: policy.Input{Leg: policy.LegTLS, Host: "api.example.com", Port: 443}, Method: "GET", Path: "/ok"}), nil
	}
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
	allowed := func() (bool, string) {
		d, err := decide()
		return err == nil && d.Verdict == policy.Inspect, fmt_(d, err)
	}
	unknown := func() (bool, string) {
		d, err := decide()
		// boxe-controller still sees the policies, and the skew.
		st, serr := w.PolicyState()
		return errors.Is(err, ErrPolicyUnknown) && w.PoliciesReady() != nil && serr == nil && st.SchemaErr != nil && len(st.Policies) == 1,
			fmt.Sprintf("%s; state %v %v", fmt_(d, err), serr, st.SchemaErr)
	}
	waitFor("allowed under the current CRD", allowed)

	// The sentinel deleted: policies unknown; re-created: decided again.
	if err := c.Delete(ctx, mustUnstructured(t, string(sentinelManifest))); err != nil {
		t.Fatal(err)
	}
	waitFor("sentinel deleted: policies unknown", func() (bool, string) {
		_, err := w.Policy(ns, labels)
		return errors.Is(err, ErrPolicyUnknown) && errors.Is(err, policyschema.ErrSentinel), fmt.Sprint(err)
	})
	createSentinel()
	waitFor("sentinel re-created: allowed", allowed)

	crdKey := types.NamespacedName{Name: v1alpha1.EgressPolicyCRDName}
	setAnnotation := func(value *string) {
		t.Helper()
		crd := &unstructured.Unstructured{}
		crd.SetGroupVersionKind(crdGVR.GroupVersion().WithKind("CustomResourceDefinition"))
		if err := c.Get(ctx, crdKey, crd); err != nil {
			t.Fatal(err)
		}
		a := crd.GetAnnotations()
		if a == nil {
			a = map[string]string{}
		}
		if value == nil {
			delete(a, v1alpha1.SchemaRevisionAnnotation)
		} else {
			a[v1alpha1.SchemaRevisionAnnotation] = *value
		}
		crd.SetAnnotations(a)
		if err := c.Update(ctx, crd); err != nil {
			t.Fatal(err)
		}
	}
	str := func(s string) *string { return &s }
	for _, tc := range []struct {
		name  string
		value *string
	}{{"older revision", str("1")}, {"revision 3, which prunes credential.awsSigV4 (P3.4)", str("3")}, {"revision 4, which prunes credential.sandboxToken (P4.6)", str("4")}, {"revision 5, which has no effects (P5.9)", str("5")}, {"revision 6, which prunes (before D82)", str("6")}, {"missing", nil}, {"unreadable", str("two")}} {
		setAnnotation(tc.value)
		waitFor(tc.name+": policies unknown", unknown)
		setAnnotation(str(strconv.Itoa(v1alpha1.SchemaRevision)))
		waitFor(tc.name+": allowed again once current", allowed)
	}
	setAnnotation(str(strconv.Itoa(v1alpha1.SchemaRevision + 1)))
	waitFor("a newer revision is accepted", allowed)

	// D82: a misspelled field under the current, non-pruning CRD. The API
	// server accepts and keeps it; the policy is rejected as Invalid, the
	// field named, and keeps denying its host, whose route would otherwise
	// be allowed.
	create(`
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: EgressPolicy
metadata: {name: typo, namespace: team}
spec:
  sandboxSelector: {matchLabels: {boxe.dev/profile: x}}
  rules:
  - https: {hosts: [api.example.com], rotues: [{methods: [GET], paths: [/ok]}]}
`)
	waitFor("the misspelled policy is rejected and its host denied", func() (bool, string) {
		p, err := w.Policy(ns, labels)
		if err != nil {
			return false, err.Error()
		}
		rej := p.Rejections()
		d := p.DecideRequest(policy.Request{Input: policy.Input{Leg: policy.LegTLS, Host: "api.example.com", Port: 443}, Method: "GET", Path: "/ok"})
		ok := len(rej) == 1 && rej[0].Policy.Name == "typo" && rej[0].Reason == v1alpha1.ReasonInvalid &&
			strings.Contains(rej[0].Message, "rotues") && d.Verdict == policy.Deny && d.Reason == policy.ReasonPolicyRejected
		return ok, fmt.Sprintf("%s, rejections %+v", fmt_(d, nil), rej)
	})
	if err := c.Delete(ctx, mustUnstructured(t, `{apiVersion: boxe.samueltorres.github.io/v1alpha1, kind: EgressPolicy, metadata: {name: typo, namespace: team}}`)); err != nil {
		t.Fatal(err)
	}
	waitFor("allowed once the misspelled policy is gone", allowed)

	// A newer CRD: add a field this build does not know, and a policy
	// using it.
	crd := &unstructured.Unstructured{}
	crd.SetGroupVersionKind(crdGVR.GroupVersion().WithKind("CustomResourceDefinition"))
	if err := c.Get(ctx, crdKey, crd); err != nil {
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
apiVersion: boxe.samueltorres.github.io/v1alpha1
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
		got := mustUnstructured(t, `{apiVersion: boxe.samueltorres.github.io/v1alpha1, kind: EgressPolicy}`)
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
	// A watch opened before the CRD changed keeps delivering objects decoded
	// (and pruned) under the old schema: the Watcher must have replaced it.
	reopened := w.pol.Opened()
	if reopened < 2 {
		t.Fatalf("EgressPolicy watch opened %d times; want it re-opened after the CRD's generation changed", reopened)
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

	// boxe-controller's status round over the same caches (P2.5): b is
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
			return policystatus.Input{SchemaErr: st.SchemaErr, SentinelErr: st.SentinelErr, Policies: st.Policies, Specs: st.Specs, Invalid: st.Invalid}, err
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
