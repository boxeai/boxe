package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

type keyPair struct {
	cert *x509.Certificate
	der  []byte
	key  *ecdsa.PrivateKey
}

func newCA(name string) *keyPair {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(30 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		log.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &keyPair{cert, der, key}
}

func (ca *keyPair) leaf(cn string, dns []string, uris []string, lifetime time.Duration) *keyPair {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(lifetime),
		DNSNames:     dns,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	for _, u := range uris {
		p, _ := url.Parse(u)
		tmpl.URIs = append(tmpl.URIs, p)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		log.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &keyPair{cert, der, key}
}

func serial() *big.Int {
	n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	return n
}

func (kp *keyPair) certPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: kp.der})
}

func (kp *keyPair) keyPEM() []byte {
	b, _ := x509.MarshalECPrivateKey(kp.key)
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: b})
}

func (kp *keyPair) write(dir, name string) {
	must(os.WriteFile(filepath.Join(dir, name+".pem"), kp.certPEM(), 0o644))
	must(os.WriteFile(filepath.Join(dir, name+".key"), kp.keyPEM(), 0o644))
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

// gen writes the spike's PKI:
//
//	sandbox-ca: issues Sandbox Certificates (sandbox-a, sandbox-b); rogue-ca issues an impostor.
//	gateway-ca: issues the gateway's serving certificate.
//	mitm-ca:    the minter signs per-name leaves with it; clients in the "Guest" trust it.
//	origin-ca:  the test origins' certificates; the gateway trusts it when re-originating.
func gen(args []string) {
	dir := "run"
	if len(args) > 0 {
		dir = args[0]
	}
	must(os.MkdirAll(dir, 0o755))
	year := 365 * 24 * time.Hour

	sbx := newCA("boxe spike sandbox-identity CA")
	sbx.write(dir, "sandbox-ca")
	sbx.leaf("sandbox-a", nil, []string{"spiffe://boxe.local/ns/research/sandbox/a"}, time.Hour).write(dir, "sandbox-a")
	sbx.leaf("sandbox-b", nil, []string{"spiffe://boxe.local/ns/research/sandbox/b"}, time.Hour).write(dir, "sandbox-b")
	sbx.leaf("sandbox-unknown", nil, []string{"spiffe://boxe.local/ns/research/sandbox/unknown"}, time.Hour).write(dir, "sandbox-unknown")
	rogue := newCA("rogue CA")
	rogue.leaf("impostor", nil, []string{"spiffe://boxe.local/ns/research/sandbox/a"}, time.Hour).write(dir, "impostor")

	gw := newCA("boxe spike gateway CA")
	gw.write(dir, "gateway-ca")
	gw.leaf("egress.boxe.test", []string{"egress.boxe.test"}, nil, year).write(dir, "gateway")

	mitm := newCA("boxe spike MITM CA")
	mitm.write(dir, "mitm-ca")

	origin := newCA("boxe spike origin CA")
	origin.write(dir, "origin-ca")
	origin.leaf("origins", []string{"api.test", "pass.test", "plain.test", "deny.test"}, nil, year).write(dir, "origin")
	log.Printf("wrote spike PKI to %s", dir)
}

func loadPair(dir, name string) tls.Certificate {
	c, err := tls.LoadX509KeyPair(filepath.Join(dir, name+".pem"), filepath.Join(dir, name+".key"))
	must(err)
	return c
}

func loadPool(dir, name string) *x509.CertPool {
	b, err := os.ReadFile(filepath.Join(dir, name+".pem"))
	must(err)
	p := x509.NewCertPool()
	p.AppendCertsFromPEM(b)
	return p
}
