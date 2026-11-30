package credentialstatus

import (
	"context"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"

	"github.com/samueltorres/boxe/internal/credprovider"
)

func obj(t *testing.T, kind, doc string) *unstructured.Unstructured {
	t.Helper()
	u := &unstructured.Unstructured{}
	if err := yaml.Unmarshal([]byte("apiVersion: boxe.samueltorres.github.io/v1alpha1\nkind: "+kind+"\n"+doc), &u.Object); err != nil {
		t.Fatal(err)
	}
	return u
}

// TestCondition: Accepted is True for a valid object, naming what it does,
// and False (Invalid) for one the gateway or the provider would ignore.
func TestCondition(t *testing.T) {
	for name, c := range map[string]struct {
		gvr       schema.GroupVersionResource
		kind, doc string
		status    metav1.ConditionStatus
		inMessage string
	}{
		"provider": {credprovider.ProviderGVR, "CredentialProvider", "metadata: {name: k8s.boxe.dev}\nspec: {address: 'p.boxe-system.svc:9443', serviceAccount: p, rpcs: [FetchSecret]}",
			metav1.ConditionTrue, "spiffe://boxe.local/ns/boxe-system/sa/p"},
		"provider with an unknown field": {credprovider.ProviderGVR, "CredentialProvider", "metadata: {name: k8s.boxe.dev}\nspec: {address: 'p:1', serviceAccount: p, rpcs: [FetchSecret], tls: false}",
			metav1.ConditionFalse, "does not decode"},
		"provider without a port": {credprovider.ProviderGVR, "CredentialProvider", "metadata: {name: k8s.boxe.dev}\nspec: {address: p, serviceAccount: p, rpcs: [FetchSecret]}",
			metav1.ConditionFalse, "spec.address"},
		"grant": {credprovider.GrantGVR, "CredentialGrant", "metadata: {name: research}\nspec: {sandboxNamespace: research, secretNamespaces: [research, shared]}",
			metav1.ConditionTrue, "Sandboxes in research may read"},
		"grant without namespaces": {credprovider.GrantGVR, "CredentialGrant", "metadata: {name: research}\nspec: {sandboxNamespace: research, secretNamespaces: []}",
			metav1.ConditionFalse, "spec.secretNamespaces"},
	} {
		cond := Condition(c.gvr, obj(t, c.kind, c.doc), "boxe.local")
		if cond.Type != "Accepted" || cond.Status != c.status || !strings.Contains(cond.Message, c.inMessage) {
			t.Errorf("%s: %+v", name, cond)
		}
		if (c.status == metav1.ConditionTrue) != (cond.Reason == "Accepted") || (c.status == metav1.ConditionFalse) != (cond.Reason == "Invalid") {
			t.Errorf("%s: reason %s", name, cond.Reason)
		}
	}
}

// TestControllerWritesStatus runs the controller against a real
// kube-apiserver: each object gets its Accepted condition for its current
// generation, and an unchanged object is not written again.
func TestControllerWritesStatus(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a kube-apiserver")
	}
	env := &envtest.Environment{CRDDirectoryPaths: []string{"../../deploy/crd"}, ErrorIfCRDPathMissing: true}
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
	dc := dynamic.NewForConfigOrDie(cfg)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c := &Controller{Dynamic: dc, TrustDomain: "boxe.local", Log: slog.New(slog.DiscardHandler)}
	go c.Run(ctx)
	p, err := dc.Resource(credprovider.ProviderGVR).Create(ctx, obj(t, "CredentialProvider",
		"metadata: {name: vault.example.com}\nspec: {address: 'vault.boxe-system.svc:9443', serviceAccount: vault, rpcs: [FetchSecret]}"), metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	g, err := dc.Resource(credprovider.GrantGVR).Create(ctx, obj(t, "CredentialGrant",
		"metadata: {name: research}\nspec: {sandboxNamespace: research, secretNamespaces: [research]}"), metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	accepted := func(gvr schema.GroupVersionResource, name string, gen int64) (string, string) {
		u, err := dc.Resource(gvr).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		conds, _, _ := unstructured.NestedSlice(u.Object, "status", "conditions")
		og, _, _ := unstructured.NestedInt64(u.Object, "status", "observedGeneration")
		for _, x := range conds {
			m := x.(map[string]any)
			if m["type"] == "Accepted" && og == gen {
				return m["status"].(string), u.GetResourceVersion()
			}
		}
		return "", u.GetResourceVersion()
	}
	wait := func(gvr schema.GroupVersionResource, name string, gen int64) string {
		t.Helper()
		deadline := time.Now().Add(20 * time.Second)
		for {
			if s, rv := accepted(gvr, name, gen); s == "True" {
				return rv
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s %s: no Accepted=True for generation %d", gvr.Resource, name, gen)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	wait(credprovider.ProviderGVR, p.GetName(), p.GetGeneration())
	rv := wait(credprovider.GrantGVR, g.GetName(), g.GetGeneration())
	if err := c.Reconcile(ctx, credprovider.GrantGVR, g.GetName()); err != nil {
		t.Fatal(err)
	}
	if _, rv2 := accepted(credprovider.GrantGVR, g.GetName(), g.GetGeneration()); rv2 != rv {
		t.Error("an unchanged grant's status was written again")
	}
	if err := c.Ready(); err != nil {
		t.Errorf("not ready: %v", err)
	}
}
