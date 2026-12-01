package credprovider

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"strconv"

	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/samueltorres/boxe/internal/credentialuri"
	"github.com/samueltorres/boxe/internal/spiffeid"
)

// InstallNamespace is the only namespace a provider's service account may
// be in: only cluster admins can run a pod there.
const InstallNamespace = "boxe-system"

// bundled are the defaults of the bundled providers: the Service address
// and the service account of each.
var bundled = map[string]struct{ address, serviceAccount string }{
	credentialuri.ProviderK8s: {"boxe-credprovider-k8s.boxe-system.svc:9443", ServiceAccount},
	credentialuri.ProviderAWS: {"boxe-credprovider-aws.boxe-system.svc:9443", AWSServiceAccount},
}

// ProviderConfig is one provider selection of the install setting
// credentialProviders, as Agent Substrate's --credential-provider: enabled
// (default true; false turns injection off, and then no other key is
// allowed), the provider's name (the host of the credential URIs it
// serves) and the address the gateway dials (defaulted for the bundled
// k8s.boxe.dev and aws.boxe.dev). boxe adds serviceAccount: the gateway
// pins the server to that service account's component SPIFFE ID in
// boxe-system. It defaults to the bundled provider's, and is required for
// any other name.
type ProviderConfig struct {
	Enabled        *bool  `json:"enabled,omitempty"`
	Name           string `json:"name,omitempty"`
	Address        string `json:"address,omitempty"`
	ServiceAccount string `json:"serviceAccount,omitempty"`
}

// Registration is a validated selection: what the gateway dials and the
// only SPIFFE ID it accepts from the server.
type Registration struct {
	Name     string
	Address  string
	SPIFFEID spiffeid.ID
}

// ParseProviders decodes and validates credentialProviders, as Substrate
// does: a JSON object, or a JSON array of them to select several providers.
// Any other key is an error. {"enabled":false} selects none (every
// credentialUri is then refused); an array entry can't be false, and names
// in an array must differ.
func ParseProviders(raw, trustDomain string) ([]Registration, error) {
	raw2 := bytes.TrimSpace([]byte(raw))
	var cfgs []ProviderConfig
	switch {
	case len(raw2) > 0 && raw2[0] == '[':
		if err := strictJSON(raw2, &cfgs); err != nil {
			return nil, err
		}
		if len(cfgs) == 0 {
			return nil, fmt.Errorf(`credentialProviders: an empty array selects nothing; write {"enabled":false} to turn injection off`)
		}
		for i, c := range cfgs {
			if c.Enabled != nil && !*c.Enabled {
				return nil, fmt.Errorf("credentialProviders[%d]: an array entry can't be enabled: false", i)
			}
		}
	case len(raw2) > 0 && raw2[0] == '{':
		var c ProviderConfig
		if err := strictJSON(raw2, &c); err != nil {
			return nil, err
		}
		if c.Enabled != nil && !*c.Enabled {
			if c.Name != "" || c.Address != "" || c.ServiceAccount != "" {
				return nil, fmt.Errorf("credentialProviders: with enabled: false no other key is allowed")
			}
			return nil, nil
		}
		cfgs = []ProviderConfig{c}
	default:
		return nil, fmt.Errorf(`credentialProviders: must be a JSON object or array, such as {"name":"k8s.boxe.dev"} or {"enabled":false}`)
	}
	seen := map[string]bool{}
	out := make([]Registration, 0, len(cfgs))
	for i, c := range cfgs {
		r, err := c.validate(trustDomain)
		if err != nil {
			return nil, fmt.Errorf("credentialProviders[%d]: %v", i, err)
		}
		if seen[r.Name] {
			return nil, fmt.Errorf("credentialProviders[%d]: name %s listed twice", i, r.Name)
		}
		seen[r.Name] = true
		out = append(out, r)
	}
	return out, nil
}

func strictJSON(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("credentialProviders: %v (keys: enabled, name, address, serviceAccount)", err)
	}
	if dec.More() {
		return fmt.Errorf("credentialProviders: trailing data after the JSON value")
	}
	return nil
}

func (c ProviderConfig) validate(trustDomain string) (Registration, error) {
	def := bundled[c.Name]
	r := Registration{Name: c.Name, Address: c.Address}
	if c.Name == "" {
		return r, fmt.Errorf("name is required")
	}
	if len(validation.IsDNS1123Subdomain(c.Name)) != 0 {
		return r, fmt.Errorf("name %q must be a lower-case DNS-1123 subdomain (the host of the URIs it serves)", c.Name)
	}
	if r.Address == "" {
		r.Address = def.address
	}
	if r.Address == "" {
		return r, fmt.Errorf("address is required for provider %s", c.Name)
	}
	host, port, err := net.SplitHostPort(r.Address)
	n, perr := strconv.Atoi(port)
	if err != nil || perr != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port || len(validation.IsDNS1123Subdomain(host)) != 0 {
		return r, fmt.Errorf("address %q must be <DNS name>:<port>", r.Address)
	}
	sa := c.ServiceAccount
	if sa == "" {
		sa = def.serviceAccount
	}
	if sa == "" {
		return r, fmt.Errorf("serviceAccount is required for provider %s", c.Name)
	}
	if len(validation.IsDNS1123Subdomain(sa)) != 0 {
		return r, fmt.Errorf("serviceAccount %q must be a service account name (a DNS-1123 subdomain)", sa)
	}
	id, err := spiffeid.Component(trustDomain, InstallNamespace, sa)
	if err != nil {
		return r, fmt.Errorf("serviceAccount: %v", err)
	}
	r.SPIFFEID = id
	return r, nil
}
