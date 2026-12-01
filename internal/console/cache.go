package console

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/metadata/metadatainformer"
	"k8s.io/client-go/tools/cache"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/credprovider"
	"github.com/samueltorres/boxe/internal/ingresspolicy"
	"github.com/samueltorres/boxe/internal/policy"
	"github.com/samueltorres/boxe/internal/sandboxcli"
)

var secretGVR = schema.GroupVersionResource{Version: "v1", Resource: "secrets"}

// resource is one watched kind and whether its watch works.
type resource struct {
	name      string
	informers []cache.SharedIndexInformer
	mu        sync.Mutex
	err       string // the last watch error, for health and empty states
}

func (r *resource) setErr(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err == nil {
		r.err = ""
		return
	}
	r.err = err.Error()
}

func (r *resource) lastErr() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.err
}

func (r *resource) synced() bool {
	for _, i := range r.informers {
		if !i.HasSynced() {
			return false
		}
	}
	return true
}

func (r *resource) list() []any {
	var out []any
	for _, i := range r.informers {
		out = append(out, i.GetStore().List()...)
	}
	return out
}

// Cache holds what the console shows, watched with the user's credentials.
// Secrets are watched as metadata only: the console never reads a Secret's
// data (docs/dev/design-decisions.md, "The console is a local web UI").
type Cache struct {
	// Namespaces is the scope: empty for every namespace.
	Namespaces []string

	boxes, claims, sandboxes, templates, pools, egress, ingress, pods, secrets, grants *resource
	all                                                                                []*resource
}

// NewCache builds the informers for namespaces (empty: all). Start them with
// Start.
func NewCache(dyn dynamic.Interface, kube kubernetes.Interface, meta metadata.Interface, namespaces []string) *Cache {
	c := &Cache{Namespaces: namespaces}
	scopes := namespaces
	if len(scopes) == 0 {
		scopes = []string{metav1.NamespaceAll}
	}
	dynRes := func(name string, gvr schema.GroupVersionResource) *resource {
		r := &resource{name: name}
		for _, ns := range scopes {
			f := dynamicinformer.NewFilteredDynamicSharedInformerFactory(dyn, 10*time.Minute, ns, nil)
			r.informers = append(r.informers, f.ForResource(gvr).Informer())
		}
		return r
	}
	c.boxes = dynRes("Sandboxes", sandboxcli.BoxeSandboxGVR)
	c.claims = dynRes("SandboxClaims", sandboxcli.ClaimGVR)
	c.sandboxes = dynRes("agent-sandbox Sandboxes", sandboxcli.SandboxGVR)
	c.templates = dynRes("SandboxTemplates", sandboxcli.TemplateGVR)
	c.pools = dynRes("SandboxWarmPools", sandboxcli.PoolGVR)
	c.egress = dynRes("EgressPolicies", sandboxcli.EgressGVR)
	c.ingress = dynRes("IngressPolicies", sandboxcli.IngressGVR)

	c.pods = &resource{name: "Pods"}
	c.secrets = &resource{name: "Secrets (metadata only)"}
	for _, ns := range scopes {
		f := informers.NewSharedInformerFactoryWithOptions(kube, 10*time.Minute, informers.WithNamespace(ns))
		c.pods.informers = append(c.pods.informers, f.Core().V1().Pods().Informer())
		mf := metadatainformer.NewFilteredSharedInformerFactory(meta, 10*time.Minute, ns, nil)
		c.secrets.informers = append(c.secrets.informers, mf.ForResource(secretGVR).Informer())
	}
	// The k8s Credential Provider's namespace policy: the ConfigMap it
	// reads at start, which namespaces' Secrets each namespace's Sandboxes
	// may read. Only that one ConfigMap is watched.
	c.grants = &resource{name: "the namespace policy ConfigMap"}
	gf := informers.NewSharedInformerFactoryWithOptions(kube, 10*time.Minute, informers.WithNamespace(credprovider.InstallNamespace),
		informers.WithTweakListOptions(func(o *metav1.ListOptions) {
			o.FieldSelector = "metadata.name=" + credprovider.NamespacePolicyConfigMap
		}))
	c.grants.informers = append(c.grants.informers, gf.Core().V1().ConfigMaps().Informer())
	c.all = []*resource{c.boxes, c.claims, c.sandboxes, c.templates, c.pools, c.egress, c.ingress, c.pods, c.secrets, c.grants}
	for _, r := range c.all {
		for _, i := range r.informers {
			_ = i.SetWatchErrorHandlerWithContext(func(_ context.Context, _ *cache.Reflector, err error) { r.setErr(err) })
		}
	}
	return c
}

// Start runs every informer until ctx ends and waits up to wait for them to
// sync. Kinds that do not sync (not installed, or not allowed) stay empty and
// report why.
func (c *Cache) Start(ctx context.Context, wait time.Duration) {
	for _, r := range c.all {
		for _, i := range r.informers {
			go i.RunWithContext(ctx)
		}
	}
	wctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	for _, r := range c.all {
		var fns []cache.InformerSynced
		for _, i := range r.informers {
			fns = append(fns, i.HasSynced)
		}
		if !cache.WaitForCacheSync(wctx.Done(), fns...) && r.lastErr() == "" {
			r.setErr(fmt.Errorf("%s did not sync in %s", r.name, wait))
		}
	}
}

// Unavailable names the kinds whose watch is failing, with the reason.
func (c *Cache) Unavailable() map[string]string {
	out := map[string]string{}
	for _, r := range c.all {
		if e := r.lastErr(); e != "" && !r.synced() {
			out[r.name] = e
		}
	}
	return out
}

func inScope(ns string, namespaces []string) bool {
	if len(namespaces) == 0 {
		return true
	}
	for _, n := range namespaces {
		if n == ns {
			return true
		}
	}
	return false
}

func unstructuredOf(r *resource, ns string) []*unstructured.Unstructured {
	var out []*unstructured.Unstructured
	for _, o := range r.list() {
		u, ok := o.(*unstructured.Unstructured)
		if !ok || (ns != "" && u.GetNamespace() != ns) {
			continue
		}
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].GetNamespace() != out[j].GetNamespace() {
			return out[i].GetNamespace() < out[j].GetNamespace()
		}
		return out[i].GetName() < out[j].GetName()
	})
	return out
}

// Boxes (boxe Sandboxes), Claims, Sandboxes (agent-sandbox's), Templates
// and Pools return the cached objects in ns ("" for all), sorted by
// namespace and name.
func (c *Cache) Boxes(ns string) []*v1alpha1.Sandbox {
	var out []*v1alpha1.Sandbox
	for _, u := range unstructuredOf(c.boxes, ns) {
		var sb v1alpha1.Sandbox
		if runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &sb) == nil {
			out = append(out, &sb)
		}
	}
	return out
}
func (c *Cache) Claims(ns string) []*unstructured.Unstructured { return unstructuredOf(c.claims, ns) }
func (c *Cache) Sandboxes(ns string) []*unstructured.Unstructured {
	return unstructuredOf(c.sandboxes, ns)
}
func (c *Cache) Templates(ns string) []*unstructured.Unstructured {
	return unstructuredOf(c.templates, ns)
}
func (c *Cache) Pools(ns string) []*unstructured.Unstructured { return unstructuredOf(c.pools, ns) }

// EgressPolicies returns the cached EgressPolicies in ns ("" for all),
// decoded as the Egress Gateway decodes them (policy.Decode, Q218): invalid
// holds the problems of each that holds a field this build does not know,
// which the gateway rejects as Invalid. The schema sentinel is included;
// callers drop it where it is not a policy.
func (c *Cache) EgressPolicies(ns string) ([]*v1alpha1.EgressPolicy, map[policy.PolicyRef][]string) {
	return policy.DecodeAll(unstructuredOf(c.egress, ns))
}

// IngressPolicies is EgressPolicies for IngressPolicies: decoded strictly
// as the Ingress Gateway does (ingresspolicy.Decode); one that does not is
// still listed, decoded from the fields this build knows, with its error in
// invalid: the gateway refuses it, and it admits nobody.
func (c *Cache) IngressPolicies(ns string) ([]*v1alpha1.IngressPolicy, map[ingresspolicy.PolicyRef]error) {
	var out []*v1alpha1.IngressPolicy
	invalid := map[ingresspolicy.PolicyRef]error{}
	for _, u := range unstructuredOf(c.ingress, ns) {
		p, err := ingresspolicy.Decode(u.Object)
		if err != nil {
			p = &v1alpha1.IngressPolicy{}
			if runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, p) != nil {
				continue
			}
			invalid[ingresspolicy.PolicyRef{Namespace: u.GetNamespace(), Name: u.GetName()}] = err
		}
		out = append(out, p)
	}
	return out, invalid
}

// Pods returns the cached pods in ns ("" for all).
func (c *Cache) Pods(ns string) []*corev1.Pod {
	var out []*corev1.Pod
	for _, o := range c.pods.list() {
		if p, ok := o.(*corev1.Pod); ok && (ns == "" || p.Namespace == ns) {
			out = append(out, p)
		}
	}
	return out
}

// SecretMeta returns the cached Secrets' metadata in ns ("" for all). There
// is no way to reach a Secret's data through the Cache.
func (c *Cache) SecretMeta(ns string) []*metav1.PartialObjectMetadata {
	var out []*metav1.PartialObjectMetadata
	for _, o := range c.secrets.list() {
		if m, ok := o.(*metav1.PartialObjectMetadata); ok && (ns == "" || m.Namespace == ns) {
			out = append(out, m)
		}
	}
	return out
}

// Grants is the k8s Credential Provider's namespace policy, parsed from its
// ConfigMap as the provider parses it: namespace -> Secret namespaces. ok
// is false while it cannot be read (not allowed, not synced, or it does not
// parse); no ConfigMap grants nothing, and reads as ok. The provider reads
// the ConfigMap at start, so an edit shows here before a restart applies
// it.
func (c *Cache) Grants() (grants map[string][]string, ok bool, reason string) {
	if !c.grants.synced() {
		reason = c.grants.lastErr()
		if reason == "" {
			reason = "not read yet"
		}
		return nil, false, reason
	}
	for _, o := range c.grants.list() {
		cm, isCM := o.(*corev1.ConfigMap)
		if !isCM || cm.Name != credprovider.NamespacePolicyConfigMap {
			continue
		}
		p, err := credprovider.ParseNamespacePolicy([]byte(cm.Data[credprovider.NamespacePolicyKey]))
		if err != nil {
			return nil, false, err.Error()
		}
		return p.Grants(), true, ""
	}
	return map[string][]string{}, true, ""
}

// TeamNamespaces are the namespaces holding anything a Team owns:
// Sandboxes, claims, templates or policies. The install's own namespace is
// left out.
func (c *Cache) TeamNamespaces() []string {
	seen := map[string]bool{}
	for _, r := range []*resource{c.boxes, c.claims, c.templates, c.pools, c.egress, c.ingress} {
		for _, o := range r.list() {
			if u, ok := o.(*unstructured.Unstructured); ok && u.GetNamespace() != "boxe-system" {
				seen[u.GetNamespace()] = true
			}
		}
	}
	for _, ns := range c.Namespaces {
		seen[ns] = true
	}
	out := make([]string, 0, len(seen))
	for ns := range seen {
		out = append(out, ns)
	}
	sort.Strings(out)
	return out
}
