package certminter

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/samueltorres/boxe/internal/localca"
)

type fixedPool struct{ p *localca.Pool }

func (f fixedPool) Current() *localca.Pool { return f.p }

func newPool(t *testing.T) *localca.Pool {
	t.Helper()
	ca, err := localca.GenerateCA("egress-mitm-test", localca.KeyTypeECDSAP256, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return &localca.Pool{CAs: []*localca.CA{ca}, ActiveForSigning: ca.ID}
}

func TestMint(t *testing.T) {
	pool := newPool(t)
	now := time.Now()
	m := &Minter{Pool: fixedPool{pool}, Now: func() time.Time { return now }}
	l, err := m.Mint("api.example.com")
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(l.ChainPEM, l.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(pair.Certificate[0])
	if got := leaf.NotAfter.Sub(leaf.NotBefore); got != LeafLifetime {
		t.Fatalf("lifetime %s", got)
	}
	if leaf.IsCA || len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "api.example.com" || len(leaf.IPAddresses) != 0 {
		t.Fatalf("leaf %+v", leaf)
	}
	roots := x509.NewCertPool()
	for _, r := range pool.TrustAnchors() {
		roots.AddCert(r)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: "api.example.com", CurrentTime: now}); err != nil {
		t.Fatal(err)
	}
	// Reused while fresh, re-minted past a third of its life.
	again, _ := m.Mint("api.example.com")
	if again.Serial != l.Serial {
		t.Fatal("not cached")
	}
	now = now.Add(6 * time.Minute)
	fresh, _ := m.Mint("api.example.com")
	if fresh.Serial == l.Serial {
		t.Fatal("stale leaf reused")
	}
}

func TestMintRefuses(t *testing.T) {
	m := &Minter{Pool: fixedPool{newPool(t)}}
	for _, name := range []string{"", "1.2.3.4", "*.example.com", "example.com.", "a..b", "-a.com", "1.2.3", "a b.com", "::1"} {
		if _, err := m.Mint(name); !errors.Is(err, ErrNameRefused) {
			t.Errorf("%q: %v", name, err)
		}
	}
	if _, err := (&Minter{Pool: fixedPool{nil}}).Mint("ok.example.com"); err == nil {
		t.Error("minted without a CA")
	}
}

func TestMintAllow(t *testing.T) {
	m := &Minter{Pool: fixedPool{newPool(t)}, Allow: func(n string) bool { return n == "ok.example.com" }}
	if _, err := m.Mint("ok.example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Mint("other.example.com"); !errors.Is(err, ErrNameRefused) {
		t.Fatalf("not refused: %v", err)
	}
}
