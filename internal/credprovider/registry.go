package credprovider

import "github.com/boxeai/boxe/internal/installsettings"

// InstallNamespace is the only namespace a provider's service account may
// be in: only cluster admins can run a pod there.
const InstallNamespace = installsettings.Namespace

// Registration is a validated selection: what the gateway dials and the
// only SPIFFE ID it accepts from the server.
type Registration = installsettings.ProviderRegistration

// ParseProviders decodes and validates credentialProviders, as Substrate
// does: a JSON object, or a JSON array of them to select several providers.
// Any other key is an error. {"enabled":false} selects none (every
// credentialUri is then refused); an array entry can't be false, and names
// in an array must differ.
func ParseProviders(raw, trustDomain string) ([]Registration, error) {
	return installsettings.ParseCredentialProviders(raw, trustDomain)
}
