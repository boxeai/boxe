package credprovider

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/cache"
	"sigs.k8s.io/yaml"
)

// The k8s provider's grant table (D91): which Sandbox namespaces may read
// Secrets in which namespaces. One ConfigMap in the install namespace, which
// only cluster admins can edit (nothing grants Teams access to
// boxe-system). The provider watches it and applies every change without a
// restart.
//
// Each data key is a Sandbox namespace; its value is a YAML list of the
// namespaces whose (labelled) Secrets that namespace's Sandboxes may read:
//
//	data:
//	  team-a: |
//	    - team-a
//	    - shared-keys
//
// Default deny. A missing ConfigMap, a namespace with no key, and an empty
// list grant nothing, not even the Sandbox's own namespace. One key per
// Sandbox namespace, so an admin (or a test) grants and revokes one
// namespace with a merge patch on its key alone.
const (
	GrantsConfigMap = "boxe-credprovider-k8s-grants"
)

// Grants is the live grant table. The zero value is not ready and refuses
// everything; Set and Clear make it ready.
type Grants struct {
	table atomic.Pointer[grantTable]
}

type grantTable struct {
	// allowed maps a Sandbox namespace to the Secret namespaces it may read.
	allowed map[string]map[string]bool
	// version is the ConfigMap's resourceVersion ("" when absent).
	version string
}

// GrantEntryError is one data key of the ConfigMap that grants nothing
// because it is malformed.
type GrantEntryError struct {
	Key string
	Err error
}

func (e GrantEntryError) Error() string { return fmt.Sprintf("grant %q: %v", e.Key, e.Err) }

// DECISION(P5.9): a malformed entry grants nothing, the others stay in
// force; the install does not ship the ConfigMap
// (docs/guides/credentials.md).
//
// ParseGrants reads the table from cm (nil: no ConfigMap, nothing granted).
// A malformed entry (a key that is not a DNS-1123 label, a value that is not
// a list of DNS-1123 labels) grants nothing and is reported; every other
// entry stays in force, so a typo in one Team's grant never widens or
// revokes another's.
func ParseGrants(cm *corev1.ConfigMap) (map[string][]string, []GrantEntryError) {
	out := map[string][]string{}
	if cm == nil {
		return out, nil
	}
	var errs []GrantEntryError
	keys := make([]string, 0, len(cm.Data))
	for k := range cm.Data {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if len(validation.IsDNS1123Label(k)) != 0 {
			errs = append(errs, GrantEntryError{k, fmt.Errorf("the key must be a Sandbox namespace (a DNS-1123 label)")})
			continue
		}
		var nss []string
		if err := yaml.UnmarshalStrict([]byte(cm.Data[k]), &nss); err != nil {
			errs = append(errs, GrantEntryError{k, fmt.Errorf("the value must be a YAML list of namespaces")})
			continue
		}
		bad := false
		for _, ns := range nss {
			if len(validation.IsDNS1123Label(ns)) != 0 {
				errs = append(errs, GrantEntryError{k, fmt.Errorf("%q is not a namespace (a DNS-1123 label)", ns)})
				bad = true
				break
			}
		}
		if bad {
			continue
		}
		slices.Sort(nss)
		out[k] = slices.Compact(nss)
	}
	if len(cm.BinaryData) > 0 {
		errs = append(errs, GrantEntryError{"binaryData", fmt.Errorf("binaryData is not read; it grants nothing")})
	}
	return out, errs
}

// Set replaces the table.
func (g *Grants) Set(grants map[string][]string, version string) {
	t := &grantTable{allowed: map[string]map[string]bool{}, version: version}
	for sbx, nss := range grants {
		m := map[string]bool{}
		for _, ns := range nss {
			m[ns] = true
		}
		t.allowed[sbx] = m
	}
	g.table.Store(t)
}

// Allowed reports whether Sandboxes of sandboxNS may read Secrets in
// secretNS, and whether the table is loaded at all (when it is not, the
// caller refuses as unavailable).
func (g *Grants) Allowed(sandboxNS, secretNS string) (allowed, ready bool) {
	t := g.table.Load()
	if t == nil {
		return false, false
	}
	return t.allowed[sandboxNS][secretNS], true
}

// Ready reports whether a table has been loaded.
func (g *Grants) Ready() bool { return g.table.Load() != nil }

// Snapshot is the table as Sandbox namespace to sorted Secret namespaces,
// for logs.
func (g *Grants) Snapshot() map[string][]string {
	t := g.table.Load()
	if t == nil {
		return nil
	}
	out := map[string][]string{}
	for sbx, m := range t.allowed {
		var nss []string
		for ns := range m {
			nss = append(nss, ns)
		}
		sort.Strings(nss)
		out[sbx] = nss
	}
	return out
}

// WatchGrants keeps g in step with ConfigMap namespace/name until ctx ends:
// an informer on that one object (the provider may get, list and watch it
// by name, nothing else). The table is ready once the first LIST is in; a
// deleted ConfigMap grants nothing from that moment.
func WatchGrants(ctx context.Context, client kubernetes.Interface, namespace, name string, g *Grants, log *slog.Logger) {
	if log == nil {
		log = slog.Default()
	}
	var mu sync.Mutex
	load := func(cm *corev1.ConfigMap) {
		mu.Lock()
		defer mu.Unlock()
		grants, errs := ParseGrants(cm)
		version := ""
		if cm != nil {
			version = cm.ResourceVersion
		}
		g.Set(grants, version)
		for _, e := range errs {
			log.Error("grant table entry refused; it grants nothing", "configmap", namespace+"/"+name, "key", e.Key, "err", e.Err.Error())
		}
		log.Info("grant table loaded", "configmap", namespace+"/"+name, "resource_version", version, "grants", grants, "refused_entries", len(errs))
	}
	sel := fields.OneTermEqualSelector("metadata.name", name).String()
	factory := informers.NewSharedInformerFactoryWithOptions(client, 10*time.Minute, informers.WithNamespace(namespace),
		informers.WithTweakListOptions(func(o *metav1.ListOptions) { o.FieldSelector = sel }))
	inf := factory.Core().V1().ConfigMaps().Informer()
	reg, err := inf.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj any) {
			if cm, ok := obj.(*corev1.ConfigMap); ok && cm.Name == name {
				load(cm)
			}
		},
		UpdateFunc: func(_, obj any) {
			if cm, ok := obj.(*corev1.ConfigMap); ok && cm.Name == name {
				load(cm)
			}
		},
		DeleteFunc: func(obj any) {
			load(nil)
		},
	})
	if err != nil {
		// Never ready: every fetch is refused as unavailable.
		log.Error("grant table watch not started", "err", err)
		return
	}
	factory.Start(ctx.Done())
	go func() {
		if !cache.WaitForCacheSync(ctx.Done(), reg.HasSynced) {
			return
		}
		// Synced with no ConfigMap: an empty table, ready.
		if !g.Ready() {
			load(nil)
		}
	}()
}
