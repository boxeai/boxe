package egress

import (
	"errors"
	"io"
	"log/slog"
	"testing"

	credproviderv1 "github.com/boxeai/boxe/api/proto/boxe/credprovider/v1"
	"github.com/boxeai/boxe/internal/installsettings"
)

type closerFunc func() error

func (f closerFunc) Close() error { return f() }

// TestDialProviders: every selected provider is dialled once, by name and
// pinned identity; a dial error stops the gateway and closes what was
// opened; no selection registers nothing.
func TestDialProviders(t *testing.T) {
	regs, err := installsettings.ParseCredentialProviders(`[{"name":"k8s.boxe.dev"},{"name":"aws.boxe.dev"}]`, "boxe.local")
	if err != nil {
		t.Fatal(err)
	}
	var dialled []installsettings.ProviderRegistration
	closed := 0
	dial := func(r installsettings.ProviderRegistration) (credproviderv1.CredentialProviderServiceClient, io.Closer, error) {
		dialled = append(dialled, r)
		return &fakeProviderClient{}, closerFunc(func() error { closed++; return nil }), nil
	}
	reg, closers, err := DialProviders(regs, dial, slog.New(slog.DiscardHandler))
	if err != nil || len(closers) != 2 || len(dialled) != 2 {
		t.Fatalf("%v %d %d", err, len(closers), len(dialled))
	}
	if reg.lookup("k8s.boxe.dev") == nil || reg.lookup("aws.boxe.dev") == nil || reg.lookup("vault.example.com") != nil {
		t.Fatal("registry by name")
	}
	if dialled[0].SPIFFEID.String() != "spiffe://boxe.local/ns/boxe-system/sa/boxe-credprovider-k8s" {
		t.Errorf("pinned %s", dialled[0].SPIFFEID)
	}

	n := 0
	failing := func(r installsettings.ProviderRegistration) (credproviderv1.CredentialProviderServiceClient, io.Closer, error) {
		n++
		if n == 2 {
			return nil, nil, errors.New("bad target")
		}
		return &fakeProviderClient{}, closerFunc(func() error { closed++; return nil }), nil
	}
	closed = 0
	if _, _, err := DialProviders(regs, failing, slog.New(slog.DiscardHandler)); err == nil || closed != 1 {
		t.Fatalf("dial error: %v, closed %d", err, closed)
	}

	none, _, err := DialProviders(nil, dial, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	p := &ProviderCredentials{Registry: none}
	if _, err := p.Fetch(t.Context(), apiURI, "spiffe://boxe.local/ns/research/sandbox/a"); !errors.Is(err, errProviderUnknown) {
		t.Fatalf("no provider: %v", err)
	}
}
