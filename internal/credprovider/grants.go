package credprovider

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/tools/cache"
)

// The k8s provider's grant table: which Sandbox namespaces may read Secrets
// in which namespaces, from the cluster's CredentialGrant objects
// (cluster-scoped, admin-only). The provider watches them and applies every
// change without a restart.
//
// Grants add up: Sandboxes of namespace A may read Secrets in namespace B
// when any valid CredentialGrant has sandboxNamespace A and lists B. Default
// deny: no CredentialGrant, or none for a namespace, grants nothing, not
// even the Sandbox's own namespace.

// Grants is the live grant table. The zero value is not ready and refuses
// everything; Set makes it ready.
type Grants struct {
	table atomic.Pointer[map[string]map[string]bool]
}

// GrantEntryError is one CredentialGrant that grants nothing because it is
// malformed.
type GrantEntryError struct {
	Name string
	Err  error
}

func (e GrantEntryError) Error() string { return fmt.Sprintf("CredentialGrant %s: %v", e.Name, e.Err) }

// ParseGrants builds the table from CredentialGrant objects, as Sandbox
// namespace to sorted Secret namespaces. An object that does not decode or
// is malformed grants nothing and is reported; every other one stays in
// force, so a mistake in one grant never widens or revokes another.
func ParseGrants(objs []*unstructured.Unstructured) (map[string][]string, []GrantEntryError) {
	out := map[string][]string{}
	var errs []GrantEntryError
	sorted := slices.Clone(objs)
	slices.SortFunc(sorted, func(a, b *unstructured.Unstructured) int { return strings.Compare(a.GetName(), b.GetName()) })
	for _, u := range sorted {
		g, err := DecodeGrant(u)
		if err == nil {
			err = ValidateGrant(g)
		}
		if err != nil {
			errs = append(errs, GrantEntryError{u.GetName(), err})
			continue
		}
		for _, ns := range g.Spec.SecretNamespaces {
			out[g.Spec.SandboxNamespace] = append(out[g.Spec.SandboxNamespace], string(ns))
		}
	}
	for k, nss := range out {
		slices.Sort(nss)
		out[k] = slices.Compact(nss)
	}
	return out, errs
}

// Set replaces the table.
func (g *Grants) Set(grants map[string][]string) {
	t := map[string]map[string]bool{}
	for sbx, nss := range grants {
		m := map[string]bool{}
		for _, ns := range nss {
			m[ns] = true
		}
		t[sbx] = m
	}
	g.table.Store(&t)
}

// Allowed reports whether Sandboxes of sandboxNS may read Secrets in
// secretNS, and whether the table is loaded at all (when it is not, the
// caller refuses as unavailable).
func (g *Grants) Allowed(sandboxNS, secretNS string) (allowed, ready bool) {
	t := g.table.Load()
	if t == nil {
		return false, false
	}
	return (*t)[sandboxNS][secretNS], true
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
	for sbx, m := range *t {
		var nss []string
		for ns := range m {
			nss = append(nss, ns)
		}
		sort.Strings(nss)
		out[sbx] = nss
	}
	return out
}

// WatchGrants keeps g in step with the cluster's CredentialGrants until ctx
// ends (the provider may get, list and watch them, nothing else). The
// table is ready once the first LIST is in: until then every fetch is
// refused as unavailable. A watch error after that keeps the last table
// while the informer lists again. Each load is logged as "grant table
// loaded" with the event, the object that changed and its resourceVersion,
// the resourceVersion of every CredentialGrant loaded (versions) and the
// whole table (namespaces are not secrets).
func WatchGrants(ctx context.Context, client dynamic.Interface, g *Grants, log *slog.Logger) {
	if log == nil {
		log = slog.Default()
	}
	inf := dynamicinformer.NewFilteredDynamicInformer(client, GrantGVR, "", 0, cache.Indexers{}, nil).Informer()
	var mu sync.Mutex
	var synced atomic.Bool
	load := func(event string, changed *unstructured.Unstructured) {
		if !synced.Load() {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		var objs []*unstructured.Unstructured
		versions := map[string]string{}
		for _, o := range inf.GetStore().List() {
			if u, ok := o.(*unstructured.Unstructured); ok {
				objs = append(objs, u)
				versions[u.GetName()] = u.GetResourceVersion()
			}
		}
		grants, errs := ParseGrants(objs)
		g.Set(grants)
		for _, e := range errs {
			log.Error("CredentialGrant refused; it grants nothing", "grant", e.Name, "err", e.Err.Error())
		}
		attrs := []any{"event", event, "grants", grants, "refused_grants", len(errs), "versions", versions}
		if changed != nil {
			attrs = append(attrs, "grant", changed.GetName(), "resource_version", changed.GetResourceVersion())
		}
		log.Info("grant table loaded", attrs...)
	}
	unstr := func(obj any) *unstructured.Unstructured {
		if d, ok := obj.(cache.DeletedFinalStateUnknown); ok {
			obj = d.Obj
		}
		u, _ := obj.(*unstructured.Unstructured)
		return u
	}
	reg, err := inf.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(obj any) { load("add", unstr(obj)) },
		UpdateFunc: func(_, obj any) { load("update", unstr(obj)) },
		DeleteFunc: func(obj any) { load("delete", unstr(obj)) },
	})
	if err != nil {
		// Never ready: every fetch is refused as unavailable.
		log.Error("CredentialGrant watch not started", "err", err)
		return
	}
	go inf.RunWithContext(ctx)
	go func() {
		if !cache.WaitForCacheSync(ctx.Done(), reg.HasSynced) {
			return
		}
		synced.Store(true)
		load("synced", nil)
	}()
}
