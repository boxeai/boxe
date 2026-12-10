package egress

import (
	"fmt"
	"io"
	"log/slog"

	credproviderv1 "github.com/boxeai/boxe/api/proto/boxe/credprovider/v1"
	"github.com/boxeai/boxe/internal/installsettings"
)

// ProviderRegistry is the gateway's Credential Providers, by name (the host
// of the URIs each serves), from the install setting credentialProviders
// as Agent Substrate's --credential-provider: fixed for the life of the
// process. A URI whose host names no provider here is refused, no call.
type ProviderRegistry struct {
	m map[string]*Provider
}

// NewProviderRegistry is a registry of ps, by name.
func NewProviderRegistry(ps map[string]*Provider) *ProviderRegistry {
	m := make(map[string]*Provider, len(ps))
	for k, v := range ps {
		m[k] = v
	}
	return &ProviderRegistry{m: m}
}

func (r *ProviderRegistry) lookup(name string) *Provider {
	if r == nil {
		return nil
	}
	return r.m[name]
}

// ProviderDialer opens a client to a registered provider, pinned to its
// SPIFFE ID.
type ProviderDialer func(installsettings.ProviderRegistration) (credproviderv1.CredentialProviderServiceClient, io.Closer, error)

// DialProviders dials every registration, as the gateway starts. Dialling
// is lazy in gRPC, so an unreachable provider is not an error here: its
// calls fail UNAVAILABLE (503) until it answers.
func DialProviders(regs []installsettings.ProviderRegistration, dial ProviderDialer, log *slog.Logger) (*ProviderRegistry, []io.Closer, error) {
	if log == nil {
		log = slog.Default()
	}
	ps := make(map[string]*Provider, len(regs))
	var closers []io.Closer
	for _, r := range regs {
		cl, closer, err := dial(r)
		if err != nil {
			for _, c := range closers {
				_ = c.Close()
			}
			return nil, nil, fmt.Errorf("credential provider %s at %s: %w", r.Name, r.Address, err)
		}
		ps[r.Name] = &Provider{Name: r.Name, Client: cl}
		if closer != nil {
			closers = append(closers, closer)
		}
		log.Info("credential provider", "name", r.Name, "address", r.Address, "peer", r.SPIFFEID.String())
	}
	if len(regs) == 0 {
		log.Warn("no credential provider selected: every request needing a credentialUri is refused")
	}
	return NewProviderRegistry(ps), closers, nil
}
