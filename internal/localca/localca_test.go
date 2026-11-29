package localca

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestMarshalRoundTripAndSign(t *testing.T) {
	ca1, err := GenerateCA("one", KeyTypeECDSAP256, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ca2, err := GenerateCA("two", KeyTypeED25519, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pool := &Pool{CAs: []*CA{ca1, ca2}, ActiveForSigning: "two"}
	b, err := Marshal(pool)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Unmarshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.TrustAnchors()) != 2 {
		t.Fatalf("anchors = %d", len(got.TrustAnchors()))
	}

	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	chain, err := got.CreateCertificate(&x509.Certificate{
		SerialNumber: big.NewInt(7),
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Minute),
	}, &leafKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(chain[0])
	if err := leaf.CheckSignatureFrom(ca2.RootCertificate); err != nil {
		t.Fatalf("leaf not signed by the active CA: %v", err)
	}

	var n int
	rest := []byte(got.TrustBundlePEM())
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		n++
	}
	if n != 2 {
		t.Fatalf("trust bundle has %d certs", n)
	}
}

func TestUnmarshalRejectsBadPools(t *testing.T) {
	ca1, _ := GenerateCA("one", KeyTypeECDSAP256, time.Hour)
	ca2, _ := GenerateCA("two", KeyTypeECDSAP256, time.Hour)
	b, _ := Marshal(&Pool{CAs: []*CA{ca1}, ActiveForSigning: "missing"})
	if _, err := Unmarshal(b); err == nil {
		t.Error("pool with unknown active CA accepted")
	}
	mismatched := &CA{ID: "one", SigningKey: ca2.SigningKey, RootCertificate: ca1.RootCertificate}
	b, _ = Marshal(&Pool{CAs: []*CA{mismatched}, ActiveForSigning: "one"})
	if _, err := Unmarshal(b); err == nil {
		t.Error("pool with mismatched key accepted")
	}
	if _, err := Unmarshal([]byte("{")); err == nil {
		t.Error("garbage accepted")
	}
}

func TestEnsureSecretNeverRegenerates(t *testing.T) {
	ctx := context.Background()
	cs := fake.NewClientset()
	p1, created, err := EnsureSecret(ctx, cs, "boxe-system", "ca", "ca-1", time.Hour)
	if err != nil || !created {
		t.Fatalf("first EnsureSecret: created=%v err=%v", created, err)
	}
	p2, created, err := EnsureSecret(ctx, cs, "boxe-system", "ca", "ca-1", time.Hour)
	if err != nil || created {
		t.Fatalf("second EnsureSecret: created=%v err=%v", created, err)
	}
	if !p1.CAs[0].RootCertificate.Equal(p2.CAs[0].RootCertificate) {
		t.Fatal("second EnsureSecret returned a different CA")
	}

	// A Secret that exists but is not a pool is an error, not overwritten.
	_, _ = cs.CoreV1().Secrets("boxe-system").Create(ctx, &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "junk", Namespace: "boxe-system"},
		Data:       map[string][]byte{SecretKey: []byte("nope")},
	}, metav1.CreateOptions{})
	if _, _, err := EnsureSecret(ctx, cs, "boxe-system", "junk", "ca-1", time.Hour); err == nil {
		t.Fatal("invalid existing Secret accepted")
	}
	s, _ := cs.CoreV1().Secrets("boxe-system").Get(ctx, "junk", metav1.GetOptions{})
	if string(s.Data[SecretKey]) != "nope" {
		t.Fatal("invalid existing Secret was overwritten")
	}
}

func TestConstrainedCA(t *testing.T) {
	ca, err := GenerateConstrainedCA("c", KeyTypeECDSAP256, time.Hour, "sandboxes.internal")
	if err != nil {
		t.Fatal(err)
	}
	b, err := Marshal(&Pool{CAs: []*CA{ca}, ActiveForSigning: "c"})
	if err != nil {
		t.Fatal(err)
	}
	p, err := Unmarshal(b)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := p.Active()
	if !got.NameConstrainedTo("sandboxes.internal") || got.NameConstrainedTo("other.internal") {
		t.Fatalf("constraints %v %v", got.RootCertificate.PermittedDNSDomains, got.RootCertificate.ExcludedIPRanges)
	}
	plain, _ := GenerateCA("p", KeyTypeECDSAP256, time.Hour)
	if plain.NameConstrainedTo("sandboxes.internal") {
		t.Fatal("an unconstrained CA reported constrained")
	}
	for _, d := range []string{"", ".x.internal", "x.internal."} {
		if _, err := GenerateConstrainedCA("c", KeyTypeECDSAP256, time.Hour, d); err == nil {
			t.Errorf("domain %q accepted", d)
		}
	}
	// EnsureSecretWith generates only when the Secret is missing.
	ctx := context.Background()
	cs := fake.NewClientset()
	calls := 0
	gen := func() (*CA, error) {
		calls++
		return GenerateConstrainedCA("c", KeyTypeECDSAP256, time.Hour, "sandboxes.internal")
	}
	p1, created, err := EnsureSecretWith(ctx, cs, "boxe-system", "ca", gen)
	if err != nil || !created {
		t.Fatal(created, err)
	}
	p2, created, err := EnsureSecretWith(ctx, cs, "boxe-system", "ca", gen)
	if err != nil || created || calls != 1 || p1.CAs[0].RootCertificate.Equal(p2.CAs[0].RootCertificate) == false {
		t.Fatalf("second call: created=%v calls=%d err=%v", created, calls, err)
	}
}
