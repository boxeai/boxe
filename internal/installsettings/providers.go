package installsettings

import (
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"
	"sigs.k8s.io/yaml"

	"github.com/samueltorres/boxe/internal/spiffeid"
)

// The RPCs a provider may declare (api/proto/boxe/credprovider/v1).
const (
	RPCFetchSecret         = "FetchSecret"
	RPCFetchAWSCredentials = "FetchAWSCredentials"
)

// Provider is one entry of the Credential Provider registry (D90). The
// gateway sends a credential URI whose host is Name to Address over mTLS,
// accepts the server only as SPIFFEID, and calls it only with an RPC in
// RPCs; a URI naming no registered provider, or one whose provider does not
// declare the RPC the effect needs, is refused without a call.
type Provider struct {
	// Name is the URI host the provider serves, a lower-case DNS-1123
	// subdomain: k8s.boxe.dev, aws.boxe.dev, or a third party's own name.
	Name string `json:"name"`
	// Address is host:port.
	Address string `json:"address"`
	// SPIFFEID is the provider's component SPIFFE ID, which its server
	// certificate must carry exactly: spiffe://<td>/ns/<install
	// namespace>/sa/<service account>.
	SPIFFEID string `json:"spiffeId"`
	// RPCs are the RPCs it serves: FetchSecret, FetchAWSCredentials, or
	// both.
	RPCs []string `json:"rpcs"`
}

// Serves reports whether p declares rpc.
func (p Provider) Serves(rpc string) bool { return slices.Contains(p.RPCs, rpc) }

// ParseProviders reads and checks the registry: a YAML (or JSON) list, each
// entry with exactly the fields of Provider, names unique.
//
// DECISION(P5.9): a provider's SPIFFE ID must be a component ID in the
// install namespace (boxe-system) of the install's trust domain. Only
// cluster admins run workloads there, so a Team that can run a pod under
// some service account of its own namespace can never present a registered
// provider's identity, and the gateway never hands a Sandbox's SPIFFE ID to
// anything a Team deployed.
func ParseProviders(raw, trustDomain string) ([]Provider, error) {
	var ps []Provider
	if err := yaml.UnmarshalStrict([]byte(raw), &ps); err != nil {
		return nil, fmt.Errorf("%s: want a YAML list of {name, address, spiffeId, rpcs}: %v", KeyCredentialProviders, err)
	}
	if strings.TrimSpace(raw) == "" {
		return nil, fmt.Errorf("%s is empty: write [] for an install with no Credential Provider", KeyCredentialProviders)
	}
	seen := map[string]bool{}
	for i, p := range ps {
		where := fmt.Sprintf("%s[%d]", KeyCredentialProviders, i)
		if len(validation.IsDNS1123Subdomain(p.Name)) != 0 {
			return nil, fmt.Errorf("%s: name %q must be a lower-case DNS-1123 subdomain (the host of the URIs it serves)", where, p.Name)
		}
		if seen[p.Name] {
			return nil, fmt.Errorf("%s: provider %s is registered twice", where, p.Name)
		}
		seen[p.Name] = true
		host, port, err := net.SplitHostPort(p.Address)
		n, perr := strconv.Atoi(port)
		if err != nil || perr != nil || n < 1 || n > 65535 || len(validation.IsDNS1123Subdomain(host)) != 0 {
			return nil, fmt.Errorf("%s (%s): address %q must be <DNS name>:<port>", where, p.Name, p.Address)
		}
		id, err := spiffeid.Parse(p.SPIFFEID)
		if err != nil {
			return nil, fmt.Errorf("%s (%s): spiffeId: %v", where, p.Name, err)
		}
		seg := strings.Split(strings.TrimPrefix(id.Path, "/"), "/")
		if id.TrustDomain != trustDomain || len(seg) != 4 || seg[0] != "ns" || seg[1] != Namespace || seg[2] != "sa" {
			return nil, fmt.Errorf("%s (%s): spiffeId %s must be spiffe://%s/ns/%s/sa/<service account>: a component of the install namespace", where, p.Name, p.SPIFFEID, trustDomain, Namespace)
		}
		if _, err := spiffeid.Component(trustDomain, Namespace, seg[3]); err != nil {
			return nil, fmt.Errorf("%s (%s): spiffeId: %v", where, p.Name, err)
		}
		if len(p.RPCs) == 0 {
			return nil, fmt.Errorf("%s (%s): rpcs must list %s, %s or both", where, p.Name, RPCFetchSecret, RPCFetchAWSCredentials)
		}
		rpcs := map[string]bool{}
		for _, r := range p.RPCs {
			if r != RPCFetchSecret && r != RPCFetchAWSCredentials {
				return nil, fmt.Errorf("%s (%s): rpc %q is not %s or %s", where, p.Name, r, RPCFetchSecret, RPCFetchAWSCredentials)
			}
			if rpcs[r] {
				return nil, fmt.Errorf("%s (%s): rpc %s listed twice", where, p.Name, r)
			}
			rpcs[r] = true
		}
	}
	if ps == nil {
		ps = []Provider{}
	}
	return ps, nil
}
