package carotation

import (
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/samueltorres/boxe/internal/localca"
)

// ParseSource reads the CA cert-manager issued into a kubernetes.io/tls
// Secret (tls.crt, tls.key) and checks it can serve as a boxe CA root: a
// self-signed CA certificate allowed to sign certificates, valid at now,
// whose key matches. If constrainTo is set, the root must carry exactly the
// name constraints localca.GenerateConstrainedCA sets for that domain. The
// CA's ID is name plus a digest of the root, so the same root always has
// the same ID.
func ParseSource(s *corev1.Secret, name, constrainTo string, now time.Time) (*localca.CA, error) {
	root, err := firstCertificate(s.Data[corev1.TLSCertKey])
	if err != nil {
		return nil, fmt.Errorf("%s: %w", corev1.TLSCertKey, err)
	}
	key, err := parseKey(s.Data[corev1.TLSPrivateKeyKey])
	if err != nil {
		return nil, fmt.Errorf("%s: %w", corev1.TLSPrivateKeyKey, err)
	}
	if !root.BasicConstraintsValid || !root.IsCA {
		return nil, errors.New("the certificate is not a CA (spec.isCA in the cert-manager Certificate)")
	}
	if root.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, errors.New("the certificate may not sign certificates (no certSign key usage)")
	}
	if err := root.CheckSignatureFrom(root); err != nil {
		return nil, fmt.Errorf("the certificate is not self-signed: %w", err)
	}
	if now.Before(root.NotBefore) || !now.Before(root.NotAfter) {
		return nil, fmt.Errorf("the certificate is not valid now (%s to %s)",
			root.NotBefore.UTC().Format(time.RFC3339), root.NotAfter.UTC().Format(time.RFC3339))
	}
	pub, ok := key.Public().(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !pub.Equal(root.PublicKey) {
		return nil, errors.New("the private key does not match the certificate")
	}
	sum := sha256.Sum256(root.Raw)
	ca := &localca.CA{ID: name + "-" + hex.EncodeToString(sum[:6]), SigningKey: key, RootCertificate: root}
	if constrainTo != "" && !ca.NameConstrainedTo(constrainTo) {
		return nil, fmt.Errorf("the root is not name-constrained to %q: critical, that one permitted DNS domain, every IPv4 and IPv6 range excluded", constrainTo)
	}
	return ca, nil
}

func firstCertificate(data []byte) (*x509.Certificate, error) {
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			return nil, errors.New("no PEM certificate")
		}
		if b.Type == "CERTIFICATE" {
			return x509.ParseCertificate(b.Bytes)
		}
	}
}

func parseKey(data []byte) (crypto.Signer, error) {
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
