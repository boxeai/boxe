//go:build e2e

package e2e

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// e2eUpstreamCA is the CA every e2e origin's certificate is signed with,
// from Secret boxe-system/boxe-e2e-upstream-ca, which hack/e2e-upstream-ca.sh
// made (make deploy and make gate run it). boxe-egress trusts it through
// ConfigMap boxe-egress-upstream-ca from its start, so no suite installs a
// CA of its own or restarts the gateway for one.
type e2eCA struct {
	cert *x509.Certificate
	key  crypto.Signer
}

var e2eUpstreamCA = sync.OnceValues(func() (e2eCA, error) {
	read := func(key string) ([]byte, error) {
		out, err := dlTry("-n", dlInstallNS, "get", "secret", "boxe-e2e-upstream-ca", "-o", "jsonpath={.data."+key+"}")
		if err != nil {
			return nil, fmt.Errorf("secret %s/boxe-e2e-upstream-ca (run hack/e2e-upstream-ca.sh, or make deploy): %v: %s", dlInstallNS, err, out)
		}
		return base64.StdEncoding.DecodeString(strings.TrimSpace(out))
	}
	crtPEM, err := read(`tls\.crt`)
	if err != nil {
		return e2eCA{}, err
	}
	keyPEM, err := read(`tls\.key`)
	if err != nil {
		return e2eCA{}, err
	}
	cb, _ := pem.Decode(crtPEM)
	kb, _ := pem.Decode(keyPEM)
	if cb == nil || kb == nil {
		return e2eCA{}, errors.New("the e2e upstream CA secret holds no PEM")
	}
	ca, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return e2eCA{}, err
	}
	var key any
	if key, err = x509.ParsePKCS8PrivateKey(kb.Bytes); err != nil {
		if key, err = x509.ParsePKCS1PrivateKey(kb.Bytes); err != nil {
			return e2eCA{}, fmt.Errorf("the e2e upstream CA key: %w", err)
		}
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return e2eCA{}, errors.New("the e2e upstream CA key cannot sign")
	}
	return e2eCA{ca, signer}, nil
})

// e2eOriginCert is a serving certificate from the e2e upstream CA for cn and
// names, with the CA, all PEM. The key is RSA, PKCS#8, which every origin
// the suites run (Floci too) reads.
func e2eOriginCert(t *testing.T, cn string, names []string) (caPEM, certPEM, keyPEM string) {
	t.Helper()
	c, err := e2eUpstreamCA()
	if err != nil {
		t.Fatal(err)
	}
	ca, caKey := c.cert, c.key
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: cn},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour), DNSNames: names,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	k8, _ := x509.MarshalPKCS8PrivateKey(key)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw})),
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k8}))
}

// e2eOriginPKI writes e2eOriginCert's CA, certificate and key for names
// into dir.
func e2eOriginPKI(t *testing.T, dir string, names []string) (caFile, certFile, keyFile string) {
	t.Helper()
	caPEM, certPEM, keyPEM := e2eOriginCert(t, "boxe e2e origin", names)
	caFile, certFile, keyFile = filepath.Join(dir, "ca.pem"), filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	for f, b := range map[string]string{caFile: caPEM, certFile: certPEM, keyFile: keyPEM} {
		if err := os.WriteFile(f, []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return caFile, certFile, keyFile
}
