package sandboxcli

import (
	"context"
	"fmt"

	"github.com/boxeai/boxe/internal/installsettings"
)

// site is what the summary knows about the install: its trust domain and
// the ingress domain hostnames are under. An empty value is unknown and is
// printed as a placeholder, never guessed.
type site struct {
	TrustDomain   string
	IngressDomain string
	// Warnings say why a value is unknown.
	Warnings []string
}

const (
	unknownTrustDomain   = "<trust-domain>"
	unknownIngressDomain = "<ingress-domain>"
)

// Warning texts. Tests match on these prefixes.
const (
	warnSettingsUnreadable = "cannot read the install settings (ConfigMap %s/%s): %v; the SPIFFE ID shows %s"
	warnIngressUnknown     = "the ingress domain is unknown: hostnames show %s"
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

// ReadSite reads the install's published settings with the user's own
// credentials. DECISION: when they cannot be read (an older install, or
// RBAC), nothing is guessed: the trust domain and the ingress domain are
// shown as placeholders, with a warning, rather than defaulted to values
// that may be another install's.
func ReadSite(ctx context.Context, c *Clients) Site {
	var st site
	s, err := installsettings.Read(ctx, c.Kube)
	if err != nil {
		st.Warnings = append(st.Warnings, fmt.Sprintf(warnSettingsUnreadable, installsettings.Namespace, installsettings.Name, shortErr(err), unknownTrustDomain),
			fmt.Sprintf(warnIngressUnknown, unknownIngressDomain))
		return st
	}
	st.TrustDomain, st.IngressDomain = s.TrustDomain, s.IngressDomain
	return st
}
