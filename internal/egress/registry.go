package egress

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/tools/cache"

	credproviderv1 "github.com/samueltorres/boxe/api/proto/boxe/credprovider/v1"
	"github.com/samueltorres/boxe/internal/credprovider"
)

// ProviderRegistry is the gateway's live view of the CredentialProviders:
// the valid ones, by name (the URI host), each with a client dialled and
// pinned to its SPIFFE ID. The zero value is not loaded, and every
// credential is refused (503) until Set is first called, which
// WatchProviders does once its first LIST is in.
type ProviderRegistry struct {
	m atomic.Pointer[map[string]*Provider]
}

// NewProviderRegistry is a registry loaded with ps.
func NewProviderRegistry(ps map[string]*Provider) *ProviderRegistry {
	r := &ProviderRegistry{}
	r.Set(ps)
	return r
}

// Set replaces the registry and marks it loaded.
func (r *ProviderRegistry) Set(ps map[string]*Provider) {
	m := make(map[string]*Provider, len(ps))
	for k, v := range ps {
		m[k] = v
	}
	r.m.Store(&m)
}

// lookup is the provider registered as name, and whether the registry is
// loaded at all.
func (r *ProviderRegistry) lookup(name string) (*Provider, bool) {
	if r == nil {
		return nil, false
	}
	m := r.m.Load()
	if m == nil {
		return nil, false
	}
	return (*m)[name], true
}

// Ready is nil once the registry is loaded.
func (r *ProviderRegistry) Ready() error {
	if _, ok := r.lookup(""); !ok {
		return errors.New("CredentialProviders not listed yet")
	}
	return nil
}

// ProviderDialer makes a client for a registration: dialled at its address
// and accepting the server only as its SPIFFE ID. The closer ends it.
type ProviderDialer func(credprovider.Registration) (credproviderv1.CredentialProviderServiceClient, io.Closer, error)

// providerConn is one dialled registration.
type providerConn struct {
	reg    credprovider.Registration
	client credproviderv1.CredentialProviderServiceClient
	closer io.Closer
}

// closeGrace is how long a connection that is no longer registered stays
// open, so calls already on it can finish.
const closeGrace = 30 * time.Second

// WatchProviders keeps reg in step with the cluster's CredentialProviders
// until ctx ends. Each valid object is registered under its name; an
// invalid one is not (its URIs get credential_provider_unknown) and is
// logged. A connection is reused while its address and SPIFFE ID stay the
// same, and closed closeGrace after it stops being used. reg is loaded
// once the first LIST is in; a watch error after that keeps the last view
// while the informer lists again.
func WatchProviders(ctx context.Context, client dynamic.Interface, trustDomain string, dial ProviderDialer, reg *ProviderRegistry, log *slog.Logger) {
	if log == nil {
		log = slog.Default()
	}
	inf := dynamicinformer.NewFilteredDynamicInformer(client, credprovider.ProviderGVR, "", 0, cache.Indexers{}, nil).Informer()
	var (
		mu     sync.Mutex
		synced atomic.Bool
		conns  = map[string]*providerConn{}
		// refused is the resourceVersion last logged as refused, per name.
		refused = map[string]string{}
	)
	rebuild := func() {
		if !synced.Load() {
			return
		}
		mu.Lock()
		defer mu.Unlock()
		next := map[string]*providerConn{}
		nextRefused := map[string]string{}
		for _, o := range inf.GetStore().List() {
			u, ok := o.(*unstructured.Unstructured)
			if !ok {
				continue
			}
			p, err := credprovider.DecodeProvider(u)
			var r credprovider.Registration
			if err == nil {
				r, err = credprovider.ValidateProvider(p, trustDomain)
			}
			if err != nil {
				if refused[u.GetName()] != u.GetResourceVersion() {
					log.Error("CredentialProvider refused; its URIs are refused as credential_provider_unknown", "provider", u.GetName(),
						"resource_version", u.GetResourceVersion(), "err", err.Error())
				}
				nextRefused[u.GetName()] = u.GetResourceVersion()
				continue
			}
			if old := conns[r.Name]; old != nil && old.reg.SameEndpoint(r) {
				c := *old
				c.reg = r
				next[r.Name] = &c
				if !slices.Equal(old.reg.RPCs, r.RPCs) {
					log.Info("credential provider", "event", "update", "name", r.Name, "address", r.Address, "peer", r.SPIFFEID.String(),
						"rpcs", r.RPCs, "resource_version", r.ResourceVersion)
				}
				continue
			}
			cl, closer, err := dial(r)
			if err != nil {
				log.Error("CredentialProvider not dialled; its URIs are refused as credential_provider_unknown", "provider", r.Name, "err", err.Error())
				continue
			}
			next[r.Name] = &providerConn{reg: r, client: cl, closer: closer}
			log.Info("credential provider", "event", "register", "name", r.Name, "address", r.Address, "peer", r.SPIFFEID.String(),
				"rpcs", r.RPCs, "resource_version", r.ResourceVersion)
		}
		ps := make(map[string]*Provider, len(next))
		for name, c := range next {
			ps[name] = &Provider{Name: name, Client: c.client, RPCs: c.reg.RPCs}
		}
		reg.Set(ps)
		for name, old := range conns {
			if n := next[name]; n != nil && n.closer == old.closer {
				continue
			}
			if next[name] == nil {
				log.Info("credential provider", "event", "remove", "name", name)
			}
			if old.closer != nil {
				time.AfterFunc(closeGrace, func() { _ = old.closer.Close() })
			}
		}
		conns, refused = next, nextRefused
		if len(next) == 0 {
			log.Warn("no credential provider registered: every request needing a credentialUri is refused")
		} else {
			names := make([]string, 0, len(next))
			for n := range next {
				names = append(names, n)
			}
			slices.Sort(names)
			log.Info("credential provider registry loaded", "providers", strings.Join(names, ","))
		}
	}
	h, err := inf.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(any) { rebuild() },
		UpdateFunc: func(any, any) { rebuild() },
		DeleteFunc: func(any) { rebuild() },
	})
	if err != nil {
		// Never loaded: every credential is refused.
		log.Error("CredentialProvider watch not started", "err", err)
		return
	}
	go inf.RunWithContext(ctx)
	go func() {
		if !cache.WaitForCacheSync(ctx.Done(), h.HasSynced) {
			return
		}
		synced.Store(true)
		rebuild()
	}()
	go func() {
		<-ctx.Done()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			if c.closer != nil {
				_ = c.closer.Close()
			}
		}
	}()
}
