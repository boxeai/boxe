package localca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 5280 key identifier, not a security use
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"time"
)

// What follows generates CAs shaped as cert-manager issues them, for tests
// and local tools; boxe's installs get theirs from cert-manager.

// KeyType selects the algorithm of a generated key.
type KeyType int

const (
	KeyTypeECDSAP256 KeyType = iota
	KeyTypeED25519
)

// Root is a self-signed root and its key.
type Root struct {
	Certificate *x509.Certificate
	Key         crypto.Signer
	// ConstrainTo is the DNS domain the root is name-constrained to, or
	// empty; its intermediates carry the same constraints.
	ConstrainTo string
}

// NewRoot generates a self-signed root valid for validity. With
// constrainTo set it carries the ingress serving name constraints for that
// domain (see NameConstrainedTo).
func NewRoot(name string, keyType KeyType, validity time.Duration, constrainTo string) (*Root, error) {
	if constrainTo != "" && (strings.HasPrefix(constrainTo, ".") || strings.HasSuffix(constrainTo, ".")) {
		return nil, fmt.Errorf("name constraint %q: want a DNS domain", constrainTo)
	}
	key, err := newKey(keyType)
	if err != nil {
		return nil, err
	}
	notBefore := time.Now().Add(-time.Minute).Truncate(time.Second)
	tmpl := caTemplate(pkix.Name{Organization: []string{"boxe"}, CommonName: name + " root " + rand.Text()[:8]}, notBefore, notBefore.Add(validity), constrainTo)
	tmpl.SubjectKeyId, err = keyID(key.Public())
	if err != nil {
		return nil, err
	}
	cert, err := sign(tmpl, tmpl, key.Public(), key)
	if err != nil {
		return nil, err
	}
	return &Root{Certificate: cert, Key: key, ConstrainTo: constrainTo}, nil
}

// Renew returns the root re-issued as cert-manager renews it with
// rotationPolicy Never: the same key and subject, a new serial and validity.
// Chains signed under the old certificate verify against the new one.
func (r *Root) Renew(validity time.Duration) (*Root, error) {
	notBefore := time.Now().Add(-time.Minute).Truncate(time.Second)
	tmpl := caTemplate(r.Certificate.Subject, notBefore, notBefore.Add(validity), r.ConstrainTo)
	tmpl.SubjectKeyId = r.Certificate.SubjectKeyId
	cert, err := sign(tmpl, tmpl, r.Key.Public(), r.Key)
	if err != nil {
		return nil, err
	}
	return &Root{Certificate: cert, Key: r.Key, ConstrainTo: r.ConstrainTo}, nil
}

// NewIntermediate issues a signing intermediate from the root, valid for
// validity (capped at the root's expiry), with a fresh key.
func (r *Root) NewIntermediate(name string, keyType KeyType, validity time.Duration) (*CA, error) {
	key, err := newKey(keyType)
	if err != nil {
		return nil, err
	}
	notBefore := time.Now().Add(-time.Minute).Truncate(time.Second)
	notAfter := notBefore.Add(validity)
	if notAfter.After(r.Certificate.NotAfter) {
		notAfter = r.Certificate.NotAfter
	}
	tmpl := caTemplate(pkix.Name{Organization: []string{"boxe"}, CommonName: name + " " + rand.Text()[:8]}, notBefore, notAfter, r.ConstrainTo)
	tmpl.SubjectKeyId, err = keyID(key.Public())
	if err != nil {
		return nil, err
	}
	cert, err := sign(tmpl, r.Certificate, key.Public(), r.Key)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(cert.Raw)
	return &CA{ID: cert.Subject.CommonName + " " + hex.EncodeToString(sum[:6]), Key: key, Certificate: cert, Root: r.Certificate}, nil
}

// GenerateCA is a fresh root (valid ten times validity) and an intermediate
// from it valid for validity.
func GenerateCA(name string, keyType KeyType, validity time.Duration) (*CA, error) {
	r, err := NewRoot(name, keyType, 10*validity, "")
	if err != nil {
		return nil, err
	}
	return r.NewIntermediate(name, keyType, validity)
}

// GenerateConstrainedCA is GenerateCA with the ingress serving name
// constraints for dnsDomain on both the root and the intermediate.
func GenerateConstrainedCA(name string, keyType KeyType, validity time.Duration, dnsDomain string) (*CA, error) {
	if dnsDomain == "" {
		return nil, errors.New("no name constraint domain")
	}
	r, err := NewRoot(name, keyType, 10*validity, dnsDomain)
	if err != nil {
		return nil, err
	}
	return r.NewIntermediate(name, keyType, validity)
}

// PEM is the CA as cert-manager writes it into a kubernetes.io/tls Secret:
// tls.crt (the intermediate), tls.key (its PKCS#8 key) and ca.crt (the root).
func (ca *CA) PEM() (tlsCrt, tlsKey, caCrt []byte, err error) {
	der, err := x509.MarshalPKCS8PrivateKey(ca.Key)
	if err != nil {
		return nil, nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Certificate.Raw}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}),
		RootPEM(ca.Root), nil
}

// RootPEM is the certificates as concatenated PEM, as a ClusterTrustBundle
// holds them.
func RootPEM(certs ...*x509.Certificate) []byte {
	var out []byte
	for _, c := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return out
}

func caTemplate(subject pkix.Name, notBefore, notAfter time.Time, constrainTo string) *x509.Certificate {
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	t := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               subject,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
	}
	if constrainTo != "" {
		t.PermittedDNSDomainsCritical = true
		t.PermittedDNSDomains = []string{constrainTo}
		t.ExcludedIPRanges = []*net.IPNet{{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}, {IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}}
	}
	return t
}

func sign(tmpl, parent *x509.Certificate, pub crypto.PublicKey, key crypto.Signer) (*x509.Certificate, error) {
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func newKey(t KeyType) (crypto.Signer, error) {
	switch t {
	case KeyTypeECDSAP256:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case KeyTypeED25519:
		_, k, err := ed25519.GenerateKey(rand.Reader)
		return k, err
	}
	return nil, errors.New("unsupported key type")
}

func keyID(pub crypto.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	sum := sha1.Sum(der) //nolint:gosec
	return sum[:], nil
}
