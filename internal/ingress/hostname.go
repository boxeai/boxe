package ingress

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"
)

// DefaultDomain is the default ingress domain (architecture section 8).
const DefaultDomain = "sandboxes.internal"

// DirectLabel is the label that puts a directly created Sandbox's hostnames
// in their own sub-domain of the namespace, as the SPIFFE ID's /direct/
// segment does (sandbox-binding.md, Q37).
const DirectLabel = "direct"

// DECISION(P4.4): a Direct Sandbox's hostnames carry an extra "direct"
// label under the namespace, mirroring the SPIFFE ID's /direct/ segment, so
// a claim and a directly created Sandbox of the same name can never share a
// hostname. Options: this; one form for both with a collision refused as
// ambiguous (fails closed, but a Direct Sandbox could be shadowed by a later
// claim); Direct Sandboxes unreachable. Claimed Sandboxes, the norm, keep
// the architecture's form exactly.
//
// Host is a parsed ingress hostname:
//
//	<port>-<claim>.<namespace>.<domain>          a Claimed Sandbox, by its claim's name
//	<port>-<sandbox>.direct.<namespace>.<domain> a Direct Sandbox, by its own name
//
// Name is the Sandbox's identity name (sandbox-binding.md): the claim's name
// for a Claimed Sandbox, the Sandbox's name for a Direct one, exactly the
// last segment of its SPIFFE ID. The two forms have a different number of
// labels, so a claim and a directly created Sandbox of the same name never
// share a hostname, and a namespace called "direct" is not ambiguous either.
type Host struct {
	Port      uint16
	Name      string
	Namespace string
	Direct    bool
}

// ErrNotIngressHost is returned for a hostname outside the scheme.
var ErrNotIngressHost = errors.New("not an ingress hostname")

// String formats h under domain.
func (h Host) String(domain string) string {
	if h.Direct {
		return fmt.Sprintf("%d-%s.%s.%s.%s", h.Port, h.Name, DirectLabel, h.Namespace, domain)
	}
	return fmt.Sprintf("%d-%s.%s.%s", h.Port, h.Name, h.Namespace, domain)
}

// SPIFFEID is the SPIFFE ID of the Sandbox this hostname names.
func (h Host) SPIFFEID(trustDomain string) string {
	seg := "/sandbox/"
	if h.Direct {
		seg = "/direct/"
	}
	return "spiffe://" + trustDomain + "/ns/" + h.Namespace + seg + h.Name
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
	var h Host
	switch {
	case len(labels) == 2:
		h.Namespace = labels[1]
	case len(labels) == 3 && labels[1] == DirectLabel:
		h.Namespace, h.Direct = labels[2], true
	default:
		return Host{}, ErrNotIngressHost
	}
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
