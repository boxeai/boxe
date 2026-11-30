package credprovider

import (
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/spiffeid"
)

// The CredentialProvider and CredentialGrant resources. Both are
// cluster-scoped and admin-only.
var (
	ProviderGVR = v1alpha1.GroupVersion.WithResource("credentialproviders")
	GrantGVR    = v1alpha1.GroupVersion.WithResource("credentialgrants")
)

// InstallNamespace is the only namespace a registered provider may run in:
// the gateway pins spiffe://<td>/ns/InstallNamespace/sa/<serviceAccount>.
const InstallNamespace = "boxe-system"

// The RPCs a provider may declare (api/proto/boxe/credprovider/v1).
const (
	RPCFetchSecret         = string(v1alpha1.RPCFetchSecret)
	RPCFetchAWSCredentials = string(v1alpha1.RPCFetchAWSCredentials)
)

// Registration is a valid CredentialProvider as the gateway uses it. The
// gateway sends a credential URI whose host is Name to Address over mTLS,
// accepts the server only as SPIFFEID, and calls it only with an RPC in
// RPCs.
type Registration struct {
	// Name is the URI host the provider serves (the object's name).
	Name string
	// Address is <DNS name>:<port>.
	Address string
	// SPIFFEID is the component ID the provider's server certificate must
	// carry exactly: spiffe://<td>/ns/boxe-system/sa/<serviceAccount>.
	SPIFFEID spiffeid.ID
	// RPCs are the RPCs it serves, sorted.
	RPCs []string
	// ResourceVersion is the object's, for logs.
	ResourceVersion string
}

// Serves reports whether r declares rpc.
func (r Registration) Serves(rpc string) bool { return slices.Contains(r.RPCs, rpc) }

// SameEndpoint reports whether r and o are dialled and pinned alike, so a
// connection made for one serves the other.
func (r Registration) SameEndpoint(o Registration) bool {
	return r.Address == o.Address && r.SPIFFEID == o.SPIFFEID
}

// DecodeProvider reads a CredentialProvider from the API's unstructured
// form. A field this build does not know refuses the object, so a newer
// schema's field is never silently ignored.
func DecodeProvider(u *unstructured.Unstructured) (*v1alpha1.CredentialProvider, error) {
	var p v1alpha1.CredentialProvider
	if err := runtime.DefaultUnstructuredConverter.FromUnstructuredWithValidation(u.Object, &p, true); err != nil {
		return nil, fmt.Errorf("does not decode: %v", err)
	}
	return &p, nil
}

// DecodeGrant reads a CredentialGrant as DecodeProvider reads a provider.
func DecodeGrant(u *unstructured.Unstructured) (*v1alpha1.CredentialGrant, error) {
	var g v1alpha1.CredentialGrant
	if err := runtime.DefaultUnstructuredConverter.FromUnstructuredWithValidation(u.Object, &g, true); err != nil {
		return nil, fmt.Errorf("does not decode: %v", err)
	}
	return &g, nil
}

// ValidateProvider checks a CredentialProvider as the CRD schema does, and
// resolves its SPIFFE ID in trustDomain. The schema already refuses what
// this refuses; the check is repeated so that a CRD that lost a rule (an
// older one, a hand edit) never lets a bad registration through.
func ValidateProvider(p *v1alpha1.CredentialProvider, trustDomain string) (Registration, error) {
	r := Registration{Name: p.Name, Address: p.Spec.Address, ResourceVersion: p.ResourceVersion}
	if len(validation.IsDNS1123Subdomain(p.Name)) != 0 {
		return r, fmt.Errorf("name %q must be a lower-case DNS-1123 subdomain (the host of the URIs it serves)", p.Name)
	}
	host, port, err := net.SplitHostPort(p.Spec.Address)
	n, perr := strconv.Atoi(port)
	if err != nil || perr != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port || len(validation.IsDNS1123Subdomain(host)) != 0 {
		return r, fmt.Errorf("spec.address %q must be <DNS name>:<port>", p.Spec.Address)
	}
	if len(validation.IsDNS1123Subdomain(p.Spec.ServiceAccount)) != 0 {
		return r, fmt.Errorf("spec.serviceAccount %q must be a service account name (a DNS-1123 subdomain)", p.Spec.ServiceAccount)
	}
	id, err := spiffeid.Component(trustDomain, InstallNamespace, p.Spec.ServiceAccount)
	if err != nil {
		return r, fmt.Errorf("spec.serviceAccount: %v", err)
	}
	r.SPIFFEID = id
	if len(p.Spec.RPCs) == 0 {
		return r, fmt.Errorf("spec.rpcs must list %s, %s or both", RPCFetchSecret, RPCFetchAWSCredentials)
	}
	for _, rpc := range p.Spec.RPCs {
		s := string(rpc)
		if s != RPCFetchSecret && s != RPCFetchAWSCredentials {
			return r, fmt.Errorf("spec.rpcs: %q is not %s or %s", s, RPCFetchSecret, RPCFetchAWSCredentials)
		}
		if slices.Contains(r.RPCs, s) {
			return r, fmt.Errorf("spec.rpcs: %s listed twice", s)
		}
		r.RPCs = append(r.RPCs, s)
	}
	slices.Sort(r.RPCs)
	return r, nil
}

// ValidateGrant checks a CredentialGrant as the CRD schema does: a Sandbox
// namespace and one or more distinct Secret namespaces, each a DNS label.
func ValidateGrant(g *v1alpha1.CredentialGrant) error {
	if len(validation.IsDNS1123Label(g.Spec.SandboxNamespace)) != 0 {
		return fmt.Errorf("spec.sandboxNamespace %q must be a namespace (a DNS-1123 label)", g.Spec.SandboxNamespace)
	}
	if len(g.Spec.SecretNamespaces) == 0 {
		return fmt.Errorf("spec.secretNamespaces must name at least one namespace")
	}
	for i, ns := range g.Spec.SecretNamespaces {
		if len(validation.IsDNS1123Label(string(ns))) != 0 {
			return fmt.Errorf("spec.secretNamespaces[%d] %q must be a namespace (a DNS-1123 label)", i, ns)
		}
		if slices.Contains(g.Spec.SecretNamespaces[:i], ns) {
			return fmt.Errorf("spec.secretNamespaces: %s listed twice", ns)
		}
	}
	return nil
}

// ProviderMessage is the Accepted message of a valid provider.
func ProviderMessage(r Registration) string {
	return fmt.Sprintf("the Egress Gateway sends boxe-secret://%s/ URIs to %s, accepts the server only as %s, and calls %s",
		r.Name, r.Address, r.SPIFFEID, strings.Join(r.RPCs, " and "))
}

// GrantMessage is the Accepted message of a valid grant.
func GrantMessage(g *v1alpha1.CredentialGrant) string {
	nss := make([]string, len(g.Spec.SecretNamespaces))
	for i, ns := range g.Spec.SecretNamespaces {
		nss[i] = string(ns)
	}
	return fmt.Sprintf("Sandboxes in %s may read Secrets labelled boxe.dev/credential: \"true\" in %s through k8s.boxe.dev",
		g.Spec.SandboxNamespace, strings.Join(nss, ", "))
}
