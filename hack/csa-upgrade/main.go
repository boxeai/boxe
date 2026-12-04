// Command csa-upgrade hands fields that `kubectl apply` (client-side apply)
// once set on the objects of a manifest to the server-side apply manager
// that now applies them (Helm's, "helm"), so that the next apply removes
// what the manifest no longer has.
//
// Server-side apply removes only fields its own manager owns. The kind test
// cluster was installed with `kubectl apply -f` before the Helm chart, so
// fields that install set (an env entry, an RBAC rule) and the chart has
// since dropped would stay on the live objects forever. hack/helm-deploy.sh
// runs this before each upgrade:
//
//	helm template ... | go run ./hack/csa-upgrade --context kind-boxe
//
// It reads the manifest's objects from stdin, and for each that exists
// patches its managedFields with k8s.io/client-go/util/csaupgrade. Objects
// with no client-side apply history are left alone.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/sets"
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/discovery/cached/memory"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/restmapper"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/util/csaupgrade"
	"sigs.k8s.io/yaml"
)

func main() {
	kctx := flag.String("context", "kind-boxe", "kubeconfig context")
	manager := flag.String("manager", "helm", "the server-side apply field manager to hand the fields to")
	flag.Parse()
	if err := run(*kctx, *manager, os.Stdin); err != nil {
		fmt.Fprintln(os.Stderr, "csa-upgrade:", err)
		os.Exit(1)
	}
}

func run(kctx, manager string, in io.Reader) error {
	cfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(clientcmd.NewDefaultClientConfigLoadingRules(),
		&clientcmd.ConfigOverrides{CurrentContext: kctx}).ClientConfig()
	if err != nil {
		return err
	}
	dc, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return err
	}
	disco, err := discovery.NewDiscoveryClientForConfig(cfg)
	if err != nil {
		return err
	}
	mapper := restmapper.NewDeferredDiscoveryRESTMapper(memory.NewMemCacheClient(disco))
	csa := sets.New("kubectl-client-side-apply", "kubectl", "kubectl-edit")
	ctx := context.Background()
	docs := utilyaml.NewYAMLReader(bufio.NewReader(in))
	upgraded := 0
	for {
		doc, err := docs.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		var obj unstructured.Unstructured
		if err := yaml.Unmarshal(doc, &obj.Object); err != nil || obj.Object == nil || obj.GetKind() == "" {
			continue
		}
		gvk := obj.GroupVersionKind()
		m, err := mapper.RESTMapping(gvk.GroupKind(), gvk.Version)
		if err != nil {
			continue // a kind the cluster does not serve yet
		}
		var ri dynamic.ResourceInterface = dc.Resource(m.Resource)
		if m.Scope.Name() == meta.RESTScopeNameNamespace {
			ri = dc.Resource(m.Resource).Namespace(obj.GetNamespace())
		}
		live, err := ri.Get(ctx, obj.GetName(), metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			continue
		} else if err != nil {
			return fmt.Errorf("%s %s: %w", gvk.Kind, obj.GetName(), err)
		}
		patch, err := csaupgrade.UpgradeManagedFieldsPatch(live, csa, manager)
		if err != nil {
			return fmt.Errorf("%s %s: %w", gvk.Kind, obj.GetName(), err)
		}
		if patch == nil {
			continue
		}
		if _, err := ri.Patch(ctx, obj.GetName(), types.JSONPatchType, patch, metav1.PatchOptions{}); err != nil {
			return fmt.Errorf("%s %s: %w", gvk.Kind, obj.GetName(), err)
		}
		upgraded++
		fmt.Printf("handed %s %s/%s's client-side apply fields to %s\n", gvk.Kind, obj.GetNamespace(), obj.GetName(), manager)
	}
	if upgraded == 0 {
		fmt.Println("no client-side apply history to hand over")
	}
	return nil
}
