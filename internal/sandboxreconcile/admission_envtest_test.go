package sandboxreconcile

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/sandboxcli"
)

const controllerSA = "system:serviceaccount:boxe-system:boxe-controller"

func decodeAll(t *testing.T, b []byte) []*unstructured.Unstructured {
	t.Helper()
	var out []*unstructured.Unstructured
	dec := utilyaml.NewYAMLOrJSONDecoder(bytes.NewReader(b), 4096)
	for {
		u := &unstructured.Unstructured{}
		if err := dec.Decode(&u.Object); err != nil {
			break
		}
		if len(u.Object) > 0 {
			out = append(out, u)
		}
	}
	return out
}

// TestCreatorStampAdmission runs deploy/charts/boxe/templates/boxe-creator.yaml in a real
// kube-apiserver (envtest, 1.37) against the boxe Sandbox rules. test/e2e's TestBoxeSandbox shows the same on kind.
func TestCreatorStampAdmission(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a kube-apiserver")
	}
	// agent-sandbox's CRDs, out of the manifest this repo installs.
	dir := t.TempDir()
	b, err := os.ReadFile("../../deploy/agent-sandbox/sandbox-with-extensions.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var crds [][]byte
	for _, u := range decodeAll(t, b) {
		if u.GetKind() == "CustomResourceDefinition" {
			y, _ := yaml.Marshal(u.Object)
			crds = append(crds, y)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "agent-sandbox.yaml"), bytes.Join(crds, []byte("\n---\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	env := &envtest.Environment{CRDDirectoryPaths: []string{"../../deploy/charts/boxe/crds", dir}, ErrorIfCRDPathMissing: true}
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		d, err := envtest.SetupEnvtestDefaultBinaryAssetsDirectory()
		if err != nil {
			t.Fatal(err)
		}
		env.BinaryAssetsDirectory, env.DownloadBinaryAssets, env.DownloadBinaryAssetsVersion = d, true, "v1.37.0"
	}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("starting envtest: %v", err)
	}
	t.Cleanup(func() { _ = env.Stop() })
	admin, err := dynamic.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	kube := kubernetes.NewForConfigOrDie(cfg)
	ctx := context.Background()
	if _, err := kube.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	pb, err := os.ReadFile("../../deploy/charts/boxe/templates/boxe-creator.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range decodeAll(t, pb) {
		gvr := map[string]string{"ValidatingAdmissionPolicy": "validatingadmissionpolicies", "ValidatingAdmissionPolicyBinding": "validatingadmissionpolicybindings",
			"MutatingAdmissionPolicy": "mutatingadmissionpolicies", "MutatingAdmissionPolicyBinding": "mutatingadmissionpolicybindings"}[u.GetKind()]
		if gvr == "" {
			t.Fatalf("unexpected %s", u.GetKind())
		}
		r := admin.Resource(schema.GroupVersionResource{Group: "admissionregistration.k8s.io", Version: "v1", Resource: gvr})
		if _, err := r.Create(ctx, u, metav1.CreateOptions{}); err != nil {
			t.Fatalf("%s %s: %v", u.GetKind(), u.GetName(), err)
		}
	}
	as := func(user string, groups ...string) dynamic.Interface {
		c := rest.CopyConfig(cfg)
		c.Impersonate = rest.ImpersonationConfig{UserName: user, Groups: append(groups, "system:masters", "system:authenticated")}
		return dynamic.NewForConfigOrDie(c)
	}
	boxes := func(d dynamic.Interface) dynamic.ResourceInterface {
		return d.Resource(sandboxcli.BoxeSandboxGVR).Namespace(ns)
	}
	newBox := func(n, stamp string) *unstructured.Unstructured {
		o := u(v1alpha1.GroupVersion.String(), "Sandbox", n, "", map[string]any{"className": "coding"})
		o.SetNamespace(ns)
		if stamp != "-" {
			o.SetAnnotations(map[string]string{AnnotationCreator: stamp})
		}
		return o
	}
	// Policies take effect a moment after they are created.
	deadline := time.Now().Add(60 * time.Second)
	for {
		_, err := boxes(as("alice")).Create(ctx, newBox("probe", "bob"), metav1.CreateOptions{DryRun: []string{"All"}})
		if err != nil && strings.Contains(err.Error(), "boxe-creator-boxe-sandbox") {
			// And the mutating policy can type its patch (a CRD's schema
			// reaches it a moment later).
			_, err = boxes(as("alice")).Create(ctx, newBox("probe", "-"), metav1.CreateOptions{DryRun: []string{"All"}})
			if err == nil {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("policies not in effect: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	refused := func(t *testing.T, policy string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("ValidatingAdmissionPolicy '%s'", policy)) {
			t.Fatalf("want refused by %s, got %v", policy, err)
		}
	}

	// alice's boxe Sandbox is stamped alice; naming bob is refused; the
	// stamp cannot be changed or removed, by alice or an admin.
	alice, err := boxes(as("alice")).Create(ctx, newBox("a", "-"), metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got := alice.GetAnnotations()[AnnotationCreator]; got != "alice" {
		t.Fatalf("stamp %q", got)
	}
	if _, err := boxes(as("alice")).Create(ctx, newBox("own", "alice"), metav1.CreateOptions{}); err != nil {
		t.Fatalf("own stamp refused: %v", err)
	}
	_, err = boxes(as("alice")).Create(ctx, newBox("b", "bob"), metav1.CreateOptions{})
	refused(t, "boxe-creator-boxe-sandbox", err)
	_, err = boxes(as("alice")).Create(ctx, newBox("e", ""), metav1.CreateOptions{})
	refused(t, "boxe-creator-boxe-sandbox", err)
	for _, ann := range []map[string]string{{AnnotationCreator: "bob"}, {}, {AnnotationCreator: ""}} {
		c := alice.DeepCopy()
		c.SetAnnotations(ann)
		_, err := boxes(admin).Update(ctx, c, metav1.UpdateOptions{})
		refused(t, "boxe-creator-boxe-sandbox", err)
	}
	other := alice.DeepCopy()
	other.SetLabels(map[string]string{"x": "y"})
	if _, err := boxes(admin).Update(ctx, other, metav1.UpdateOptions{}); err != nil {
		t.Fatalf("an unrelated update refused: %v", err)
	}

}
