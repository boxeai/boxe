package sandboxcli

import (
	"context"
	"fmt"

	"github.com/boxeai/boxe/internal/installsettings"
)

// site is what the summary knows about the install: its trust domain. An
// empty value is unknown and is printed as a placeholder, never guessed.
type site struct {
	TrustDomain string
	// Warnings say why a value is unknown.
	Warnings []string
}

const unknownTrustDomain = "<trust-domain>"

// Warning texts. Tests match on these prefixes.
const warnSettingsUnreadable = "cannot read the install settings (ConfigMap %s/%s): %v; the SPIFFE ID shows %s"

func (s site) trustDomain() string {
	if s.TrustDomain == "" {
		return unknownTrustDomain
	}
	return s.TrustDomain
}

// ReadSite reads the install's published settings with the user's own
// credentials. DECISION: when they cannot be read (an older install, or
// RBAC), nothing is guessed: the trust domain is shown as a placeholder,
// with a warning, rather than defaulted to a value that may be another
// install's.
func ReadSite(ctx context.Context, c *Clients) Site {
	var st site
	s, err := installsettings.Read(ctx, c.Kube)
	if err != nil {
		st.Warnings = append(st.Warnings, fmt.Sprintf(warnSettingsUnreadable, installsettings.Namespace, installsettings.Name, shortErr(err), unknownTrustDomain))
		return st
	}
	st.TrustDomain = s.TrustDomain
	return st
}
