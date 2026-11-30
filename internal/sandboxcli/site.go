package sandboxcli

import (
	"context"
	"fmt"

	"github.com/samueltorres/boxe/internal/installsettings"
)

// site is what the summary knows about the install: its trust domain and
// the ingress domain hostnames are under. An empty value is unknown and is
// printed as a placeholder, never guessed.
type site struct {
	TrustDomain   string
	IngressDomain string
	// Warnings say why a value is unknown or overridden.
	Warnings []string
}

const (
	unknownTrustDomain   = "<trust-domain>"
	unknownIngressDomain = "<ingress-domain>"
)

// Warning texts. Tests match on these prefixes.
const (
	warnSettingsUnreadable = "cannot read the install settings (ConfigMap %s/%s): %v; the SPIFFE ID shows %s"
	warnIngressUnknown     = "hostnames show %s: pass --ingress-domain"
	warnIngressOverride    = "--ingress-domain %s differs from the install's published ingress domain %s: hostnames are under %s"
)

func (s site) trustDomain() string {
	if s.TrustDomain == "" {
		return unknownTrustDomain
	}
	return s.TrustDomain
}

func (s site) ingressDomain() string {
	if s.IngressDomain == "" {
		return unknownIngressDomain
	}
	return s.IngressDomain
}

// site reads the install's published settings with the user's own
// credentials (P5.6). --ingress-domain overrides the published ingress
// domain. DECISION(P5.6): when the settings cannot be read (an older
// install, or RBAC), nothing is guessed: the trust domain and, without
// --ingress-domain, the ingress domain are shown as placeholders, with a
// warning, rather than defaulted to values that may be another install's.
func (f *flags) site(ctx context.Context, c *Clients) site {
	var override string
	if f.ingressDomain != nil {
		override = *f.ingressDomain
	}
	return readSite(ctx, c, override)
}

// ReadSite reads the install's published settings as the summary uses them,
// with no override.
func ReadSite(ctx context.Context, c *Clients) Site { return readSite(ctx, c, "") }

func readSite(ctx context.Context, c *Clients, override string) site {
	st := site{IngressDomain: override}
	s, err := installsettings.Read(ctx, c.Kube)
	if err != nil {
		st.Warnings = append(st.Warnings, fmt.Sprintf(warnSettingsUnreadable, installsettings.Namespace, installsettings.Name, shortErr(err), unknownTrustDomain))
		if override == "" {
			st.Warnings = append(st.Warnings, fmt.Sprintf(warnIngressUnknown, unknownIngressDomain))
		}
		return st
	}
	st.TrustDomain = s.TrustDomain
	switch {
	case override == "":
		st.IngressDomain = s.IngressDomain
	case override != s.IngressDomain:
		st.Warnings = append(st.Warnings, fmt.Sprintf(warnIngressOverride, override, s.IngressDomain, override))
	}
	return st
}
