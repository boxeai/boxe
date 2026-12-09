package ingress

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"
)

// DefaultDomain is the default ingress domain (architecture section 7).
const DefaultDomain = "sandboxes.internal"

// Host is a parsed ingress hostname:
//
//	<port>-<claim>.<namespace>.<domain>
//
// Name is the Sandbox's identity name (sandbox-binding.md): its claim's
// name, exactly the last segment of its SPIFFE ID.
type Host struct {
	Port      uint16
	Name      string
	Namespace string
}

// ErrNotIngressHost is returned for a hostname outside the scheme.
var ErrNotIngressHost = errors.New("not an ingress hostname")

// String formats h under domain.
func (h Host) String(domain string) string {
	return fmt.Sprintf("%d-%s.%s.%s", h.Port, h.Name, h.Namespace, domain)
}

// SPIFFEID is the SPIFFE ID of the Sandbox this hostname names.
func (h Host) SPIFFEID(trustDomain string) string {
	return "spiffe://" + trustDomain + "/ns/" + h.Namespace + "/sandbox/" + h.Name
}

// ValidateDomain checks an ingress domain: a lower-case DNS name with at
// least two labels, no trailing dot.
func ValidateDomain(domain string) error {
	if errs := validation.IsDNS1123Subdomain(domain); len(errs) > 0 {
		return fmt.Errorf("ingress domain %q: %s", domain, strings.Join(errs, "; "))
	}
	if !strings.Contains(domain, ".") {
		return fmt.Errorf("ingress domain %q: want at least two labels", domain)
	}
	return nil
}

// ParseHost parses host (a TLS server name or the host part of :authority)
// under domain. Host names compare case-insensitively; anything else that
// is not exactly the scheme (a trailing dot, a port with a leading zero, a
// name that is not a DNS-1123 label, extra labels) is ErrNotIngressHost.
func ParseHost(host, domain string) (Host, error) {
	host = strings.ToLower(host)
	rest, ok := strings.CutSuffix(host, "."+domain)
	if !ok || rest == "" {
		return Host{}, ErrNotIngressHost
	}
	labels := strings.Split(rest, ".")
	if len(labels) != 2 {
		return Host{}, ErrNotIngressHost
	}
	h := Host{Namespace: labels[1]}
	if len(validation.IsDNS1123Label(h.Namespace)) > 0 {
		return Host{}, ErrNotIngressHost
	}
	portText, name, ok := strings.Cut(labels[0], "-")
	if !ok || len(portText) == 0 || len(portText) > 5 || portText[0] == '0' || strings.Trim(portText, "0123456789") != "" {
		return Host{}, ErrNotIngressHost
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return Host{}, ErrNotIngressHost
	}
	if len(validation.IsDNS1123Label(name)) > 0 || len(labels[0]) > validation.DNS1123LabelMaxLength {
		return Host{}, ErrNotIngressHost
	}
	h.Port, h.Name = uint16(port), name
	return h, nil
}
