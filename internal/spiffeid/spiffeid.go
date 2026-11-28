// Package spiffeid parses and builds the SPIFFE IDs boxe uses: component IDs
// of the form spiffe://<trust-domain>/ns/<namespace>/sa/<service-account>.
package spiffeid

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// ID is a parsed SPIFFE ID. The zero value is not a valid ID.
type ID struct {
	TrustDomain string
	// Path starts with "/" and has no trailing slash.
	Path string
}

// String returns the ID in URI form.
func (id ID) String() string {
	return "spiffe://" + id.TrustDomain + id.Path
}

// IsZero reports whether id is the zero value.
func (id ID) IsZero() bool { return id.TrustDomain == "" && id.Path == "" }

// Component returns the component identity of a Kubernetes service account.
func Component(trustDomain, namespace, serviceAccount string) (ID, error) {
	if err := ValidateTrustDomain(trustDomain); err != nil {
		return ID{}, err
	}
	for _, seg := range []string{namespace, serviceAccount} {
		if err := validateSegment(seg); err != nil {
			return ID{}, err
		}
	}
	return ID{TrustDomain: trustDomain, Path: "/ns/" + namespace + "/sa/" + serviceAccount}, nil
}

// MustComponent is Component for constants in tests and configuration; it
// panics on an invalid input.
func MustComponent(trustDomain, namespace, serviceAccount string) ID {
	id, err := Component(trustDomain, namespace, serviceAccount)
	if err != nil {
		panic(err)
	}
	return id
}

// Parse parses a SPIFFE ID, enforcing the SPIFFE ID specification: scheme
// "spiffe", a lowercase trust domain, no userinfo, port, query or fragment,
// and a path of non-empty segments that are not "." or "..".
func Parse(s string) (ID, error) {
	if !strings.HasPrefix(s, "spiffe://") {
		return ID{}, fmt.Errorf("spiffe id %q: scheme must be spiffe", s)
	}
	rest := strings.TrimPrefix(s, "spiffe://")
	td, path, _ := strings.Cut(rest, "/")
	if err := ValidateTrustDomain(td); err != nil {
		return ID{}, fmt.Errorf("spiffe id %q: %w", s, err)
	}
	if path == "" {
		return ID{}, fmt.Errorf("spiffe id %q: no path", s)
	}
	for seg := range strings.SplitSeq(path, "/") {
		if err := validateSegment(seg); err != nil {
			return ID{}, fmt.Errorf("spiffe id %q: %w", s, err)
		}
	}
	return ID{TrustDomain: td, Path: "/" + path}, nil
}

// MustParse is Parse that panics on error.
func MustParse(s string) ID {
	id, err := Parse(s)
	if err != nil {
		panic(err)
	}
	return id
}

// ValidateTrustDomain checks a trust domain name: lowercase letters, digits,
// dots, dashes and underscores.
func ValidateTrustDomain(td string) error {
	if td == "" {
		return errors.New("trust domain is empty")
	}
	for _, c := range td {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return fmt.Errorf("trust domain %q: invalid character %q", td, c)
		}
	}
	return nil
}

func validateSegment(seg string) error {
	switch seg {
	case "":
		return errors.New("empty path segment")
	case ".", "..":
		return fmt.Errorf("path segment %q not allowed", seg)
	}
	for _, c := range seg {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return fmt.Errorf("path segment %q: invalid character %q", seg, c)
		}
	}
	return nil
}

// URL returns the ID as a URL, for a certificate's URI SAN.
func (id ID) URL() *url.URL {
	return &url.URL{Scheme: "spiffe", Host: id.TrustDomain, Path: id.Path}
}

// FromCertificate returns the SPIFFE ID of an X.509-SVID: the certificate must
// carry exactly one URI SAN, and it must be a SPIFFE ID.
func FromCertificate(cert *x509.Certificate) (ID, error) {
	if len(cert.URIs) != 1 {
		return ID{}, fmt.Errorf("certificate has %d URI SANs, want exactly 1", len(cert.URIs))
	}
	return Parse(cert.URIs[0].String())
}
