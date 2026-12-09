// Package localca loads the signing CA a boxe signer holds: an intermediate
// CA that cert-manager issues from a long-lived self-signed root and renews,
// written to a kubernetes.io/tls Secret (tls.crt, tls.key, ca.crt). A signer
// signs leaves with the intermediate, caps each leaf at the intermediate's
// expiry and serves the chain leaf + intermediate; verifiers trust only the
// root. The signer never holds the root's key.
package localca

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
)

// ErrNoCA is returned when no valid CA has been loaded yet.
var ErrNoCA = errors.New("no signing CA loaded")

// CA is a signing intermediate and the root it chains to.
type CA struct {
	// ID names the intermediate in logs and conditions: its common name
	// and a digest of the certificate.
	ID string
	// Key is the intermediate's private key.
	Key crypto.Signer
	// Certificate is the intermediate, the issuer of every leaf.
	Certificate *x509.Certificate
	// Root is the self-signed root the intermediate chains to, as
	// published in the CA's ClusterTrustBundle.
	Root *x509.Certificate
}

// NotAfter is the end of the intermediate's validity (never after the
// root's): no leaf may outlive it.
func (ca *CA) NotAfter() time.Time {
	if ca.Root.NotAfter.Before(ca.Certificate.NotAfter) {
		return ca.Root.NotAfter
	}
	return ca.Certificate.NotAfter
}

// CreateCertificate signs template for subjectPublicKey with the
// intermediate and returns the chain to serve, leaf first: the leaf and the
// intermediate, never the root. A template that would outlive the
// intermediate is refused: the caller caps notAfter at NotAfter first.
func (ca *CA) CreateCertificate(template *x509.Certificate, subjectPublicKey crypto.PublicKey) ([][]byte, error) {
	if template.NotAfter.After(ca.NotAfter()) {
		return nil, fmt.Errorf("leaf would expire at %s, after its CA %q (%s)",
			template.NotAfter.UTC().Format(time.RFC3339), ca.ID, ca.NotAfter().UTC().Format(time.RFC3339))
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.Certificate, subjectPublicKey, ca.Key)
	if err != nil {
		return nil, fmt.Errorf("while creating certificate: %w", err)
	}
	return [][]byte{der, ca.Certificate.Raw}, nil
}

// Roots is a pool holding the root alone.
func (ca *CA) Roots() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.Root)
	return p
}

// NameConstrainedTo reports whether both the root and the intermediate
// carry exactly the name constraints of an ingress serving CA for
// dnsDomain (see NameConstrainedTo).
func (ca *CA) NameConstrainedTo(dnsDomain string) bool {
	return NameConstrainedTo(ca.Root, dnsDomain) && NameConstrainedTo(ca.Certificate, dnsDomain)
}

// NameConstrainedTo reports whether c carries exactly the name constraints
// boxe requires of its ingress serving CA: critical, the one permitted DNS
// subtree dnsDomain (the domain and every name under it), every IPv4 and
// IPv6 address excluded, and nothing else. A leaf for any other name, or
// for an IP address, then fails verification in clients that enforce
// constraints (Go, OpenSSL, BoringSSL).
func NameConstrainedTo(c *x509.Certificate, dnsDomain string) bool {
	if !c.PermittedDNSDomainsCritical || len(c.PermittedDNSDomains) != 1 || !strings.EqualFold(c.PermittedDNSDomains[0], dnsDomain) {
		return false
	}
	if len(c.ExcludedDNSDomains) != 0 || len(c.PermittedIPRanges) != 0 || len(c.PermittedEmailAddresses) != 0 ||
		len(c.ExcludedEmailAddresses) != 0 || len(c.PermittedURIDomains) != 0 || len(c.ExcludedURIDomains) != 0 {
		return false
	}
	v4, v6 := false, false
	for _, n := range c.ExcludedIPRanges {
		ones, bits := n.Mask.Size()
		switch {
		case ones == 0 && bits == 32:
			v4 = true
		case ones == 0 && bits == 128:
			v6 = true
		default:
			return false
		}
	}
	return v4 && v6
}

// CheckRoot checks that root can serve as a boxe CA root at now: a
// self-signed CA certificate allowed to sign certificates and valid now.
// With constrainTo set, it must also carry exactly the ingress serving
// name constraints for that domain.
func CheckRoot(root *x509.Certificate, constrainTo string, now time.Time) error {
	if !root.BasicConstraintsValid || !root.IsCA {
		return errors.New("the root is not a CA certificate")
	}
	if root.KeyUsage&x509.KeyUsageCertSign == 0 {
		return errors.New("the root may not sign certificates (no certSign key usage)")
	}
	if !selfSigned(root) {
		return errors.New("the root is not self-signed")
	}
	if err := validAt(root, now); err != nil {
		return fmt.Errorf("the root %w", err)
	}
	if constrainTo != "" && !NameConstrainedTo(root, constrainTo) {
		return fmt.Errorf("the root is not name-constrained to %q: critical, that one permitted DNS domain, every IPv4 and IPv6 range excluded", constrainTo)
	}
	return nil
}

func selfSigned(c *x509.Certificate) bool {
	return bytes.Equal(c.RawSubject, c.RawIssuer) && c.CheckSignatureFrom(c) == nil
}

type notYetValidError struct {
	notBefore time.Time
	notAfter  time.Time
}

func (e *notYetValidError) Error() string {
	return fmt.Sprintf("is not valid now (%s to %s)", e.notBefore.UTC().Format(time.RFC3339), e.notAfter.UTC().Format(time.RFC3339))
}

func validAt(c *x509.Certificate, now time.Time) error {
	if now.Before(c.NotBefore) {
		return &notYetValidError{notBefore: c.NotBefore, notAfter: c.NotAfter}
	}
	if !now.Before(c.NotAfter) {
		return fmt.Errorf("is not valid now (%s to %s)", c.NotBefore.UTC().Format(time.RFC3339), c.NotAfter.UTC().Format(time.RFC3339))
	}
	return nil
}

// ParseChain reads the intermediate (the first certificate of tlsCrt) and
// its root (the certificate of caCrt that signed it), and checks the pair
// at now: the intermediate is a CA allowed to sign certificates, is not
// self-signed, is valid now, and is signed by a root that passes CheckRoot.
// No private key is read: this is what the trust bundle publisher uses.
func ParseChain(tlsCrt, caCrt []byte, now time.Time) (intermediate, root *x509.Certificate, err error) {
	certs, err := Certificates(tlsCrt)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", corev1.TLSCertKey, err)
	}
	intermediate = certs[0]
	if !intermediate.BasicConstraintsValid || !intermediate.IsCA {
		return nil, nil, errors.New("the intermediate is not a CA certificate")
	}
	if intermediate.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, nil, errors.New("the intermediate may not sign certificates (no certSign key usage)")
	}
	if selfSigned(intermediate) {
		return nil, nil, errors.New("the signing certificate is self-signed: a signer must hold an intermediate, never a root")
	}
	if err := validAt(intermediate, now); err != nil {
		return nil, nil, fmt.Errorf("the intermediate %w", err)
	}
	roots, err := Certificates(caCrt)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", corev1.ServiceAccountRootCAKey, err)
	}
	var rootErr error
	for _, r := range roots {
		if intermediate.CheckSignatureFrom(r) == nil && bytes.Equal(intermediate.RawIssuer, r.RawSubject) {
			if err := CheckRoot(r, "", now); err != nil {
				rootErr = err
				continue
			}
			root = r
			break
		}
	}
	if root == nil {
		if rootErr != nil {
			return nil, nil, rootErr
		}
		return nil, nil, fmt.Errorf("no certificate of %s signed the intermediate", corev1.ServiceAccountRootCAKey)
	}
	return intermediate, root, nil
}

// Parse reads a signing CA from the three PEM files of a kubernetes.io/tls
// Secret cert-manager writes for an intermediate: tls.crt (the
// intermediate first), tls.key (its key) and ca.crt (the root). It applies
// ParseChain and checks the key matches the intermediate.
func Parse(tlsCrt, tlsKey, caCrt []byte, now time.Time) (*CA, error) {
	intermediate, root, err := ParseChain(tlsCrt, caCrt, now)
	if err != nil {
		return nil, err
	}
	key, err := ParseKey(tlsKey)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", corev1.TLSPrivateKeyKey, err)
	}
	pub, ok := key.Public().(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !pub.Equal(intermediate.PublicKey) {
		return nil, errors.New("the private key does not match the intermediate")
	}
	sum := sha256.Sum256(intermediate.Raw)
	return &CA{
		ID:          intermediate.Subject.CommonName + " " + hex.EncodeToString(sum[:6]),
		Key:         key,
		Certificate: intermediate,
		Root:        root,
	}, nil
}

// FromSecret is Parse on a kubernetes.io/tls Secret's data.
func FromSecret(s *corev1.Secret, now time.Time) (*CA, error) {
	return Parse(s.Data[corev1.TLSCertKey], s.Data[corev1.TLSPrivateKeyKey], s.Data[corev1.ServiceAccountRootCAKey], now)
}

// Certificates parses every CERTIFICATE block of a PEM bundle; there must
// be at least one.
func Certificates(data []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("no PEM certificate")
	}
	return out, nil
}

// ParseKey parses a PEM private key: PKCS#8, SEC 1 (EC) or PKCS#1 (RSA).
func ParseKey(data []byte) (crypto.Signer, error) {
	b, _ := pem.Decode(data)
	if b == nil {
		return nil, errors.New("no PEM private key")
	}
	var key any
	var err error
	switch b.Type {
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(b.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(b.Bytes)
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(b.Bytes)
	default:
		return nil, fmt.Errorf("unsupported PEM block %q", b.Type)
	}
	if err != nil {
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("key of type %T cannot sign", key)
	}
	return signer, nil
}
