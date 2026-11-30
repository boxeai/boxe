package egress

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"

	credproviderv1 "github.com/samueltorres/boxe/api/proto/boxe/credprovider/v1"
	"github.com/samueltorres/boxe/internal/credprovider"
)

// TestRegistryNotLoaded: until the CredentialProviders are listed, every
// credential is refused as unavailable (503), with no call, even for a
// provider the install ships.
func TestRegistryNotLoaded(t *testing.T) {
	const sbx = "spiffe://boxe.local/ns/research/sandbox/a"
	for name, p := range map[string]*ProviderCredentials{
		"nil credentials": nil,
		"nil registry":    {},
		"not loaded":      {Registry: &ProviderRegistry{}},
	} {
		_, err := p.Fetch(context.Background(), apiURI, sbx)
		if !errors.Is(err, errRegistryNotLoaded) || credprovider.HTTPStatus(err) != 503 || failureOf(err) != "PROVIDER_REGISTRY_NOT_LOADED" {
			t.Errorf("%s: FetchSecret %v", name, err)
		}
		_, err = p.FetchAWS(context.Background(), AWSRequest{URI: credentialuriAWS, SandboxSPIFFEID: sbx})
		if !errors.Is(err, errRegistryNotLoaded) {
			t.Errorf("%s: FetchAWSCredentials %v", name, err)
		}
		if code, reason := refusalOf(err); code != 503 || reason != ReasonCredentialUnavailable {
			t.Errorf("%s: %d %s", name, code, reason)
		}
		if !calledNoProvider(err) {
			t.Errorf("%s: counted as a call", name)
		}
	}
	if (&ProviderRegistry{}).Ready() == nil || NewProviderRegistry(nil).Ready() != nil {
		t.Error("Ready does not follow loading")
	}
}

type closeCounter struct {
	mu     sync.Mutex
	closed map[string]int
	name   string
}

func (c *closeCounter) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed[c.name]++
	return nil
}

func providerUnstructured(name, address, sa string, rpcs ...string) *unstructured.Unstructured {
	rs := make([]any, len(rpcs))
	for i, r := range rpcs {
		rs[i] = r
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "boxe.samueltorres.github.io/v1alpha1", "kind": "CredentialProvider",
		"metadata": map[string]any{"name": name},
		"spec":     map[string]any{"address": address, "serviceAccount": sa, "rpcs": rs},
	}}
}

// TestWatchProviders: the registry follows the CredentialProviders live:
// loaded (empty) once listed, a created one is dialled pinned to its
// component SPIFFE ID, an RPC change keeps the connection, an address
// change dials anew, an invalid one is not registered, and a deleted one
// is removed.
func TestWatchProviders(t *testing.T) {
	client := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{credprovider.ProviderGVR: "CredentialProviderList"})
	var mu sync.Mutex
	var dialled []string
	closes := &closeCounter{closed: map[string]int{}}
	dial := func(r credprovider.Registration) (credproviderv1.CredentialProviderServiceClient, io.Closer, error) {
		mu.Lock()
		defer mu.Unlock()
		dialled = append(dialled, r.Address+" "+r.SPIFFEID.String())
		return &fakeProviderClient{}, &closeCounter{closed: closes.closed, name: r.Address}, nil
	}
	reg := &ProviderRegistry{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	WatchProviders(ctx, client, "boxe.local", dial, reg, slog.New(slog.DiscardHandler))
	wait := func(what string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for !cond() {
			if time.Now().After(deadline) {
				t.Fatalf("timed out: %s", what)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	get := func(name string) *Provider { p, _ := reg.lookup(name); return p }
	wait("loaded with no CredentialProvider", func() bool { return reg.Ready() == nil })
	ps := client.Resource(credprovider.ProviderGVR)
	if _, err := ps.Create(ctx, providerUnstructured("vault.example.com", "vault.boxe-system.svc:9443", "vault", "FetchSecret"), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := ps.Create(ctx, providerUnstructured("bad.example.com", "no-port", "x", "FetchSecret"), metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	wait("registered", func() bool { return get("vault.example.com") != nil })
	if get("bad.example.com") != nil {
		t.Error("an invalid CredentialProvider was registered")
	}
	mu.Lock()
	if len(dialled) != 1 || dialled[0] != "vault.boxe-system.svc:9443 spiffe://boxe.local/ns/boxe-system/sa/vault" {
		t.Errorf("dialled %v", dialled)
	}
	mu.Unlock()
	if _, err := ps.Update(ctx, providerUnstructured("vault.example.com", "vault.boxe-system.svc:9443", "vault", "FetchSecret", "FetchAWSCredentials"), metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	wait("RPCs updated", func() bool { p := get("vault.example.com"); return p != nil && len(p.RPCs) == 2 })
	mu.Lock()
	if len(dialled) != 1 {
		t.Errorf("an RPC change dialled again: %v", dialled)
	}
	mu.Unlock()
	if _, err := ps.Update(ctx, providerUnstructured("vault.example.com", "vault2.boxe-system.svc:9443", "vault", "FetchSecret"), metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	wait("address change dialled", func() bool { mu.Lock(); defer mu.Unlock(); return len(dialled) == 2 })
	if err := ps.Delete(ctx, "vault.example.com", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	wait("removed", func() bool { return get("vault.example.com") == nil })
	if reg.Ready() != nil {
		t.Error("an empty registry is not loaded")
	}
}
