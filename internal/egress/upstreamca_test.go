package egress

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func testCertPEM(t *testing.T, cn string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func waitUpstreamCA(t *testing.T, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func TestUpstreamCAWatcherReloadsAndValidates(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dir := t.TempDir()
	basePEM := testCertPEM(t, "base-root")
	extra1 := testCertPEM(t, "extra-root-1")
	extra2 := testCertPEM(t, "extra-root-2")

	if err := os.WriteFile(filepath.Join(dir, UpstreamCABaseFile), basePEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, UpstreamCABundleFile), basePEM, 0o644); err != nil {
		t.Fatal(err)
	}

	cs := fake.NewSimpleClientset()
	w := NewUpstreamCAWatcher(cs, "boxe-system", UpstreamCAConfigMap, dir, nil)
	go w.Run(ctx)

	bundlePath := filepath.Join(dir, UpstreamCABundleFile)
	readBundle := func() []byte {
		b, _ := os.ReadFile(bundlePath)
		return b
	}

	// Create ConfigMap with extra1: merged into ca.pem.
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: UpstreamCAConfigMap, Namespace: "boxe-system"},
		Data:       map[string]string{"ca.pem": string(extra1)},
	}
	if _, err := cs.CoreV1().ConfigMaps("boxe-system").Create(ctx, cm, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	waitUpstreamCA(t, "extra1 added", func() bool {
		b := readBundle()
		return bytes.Contains(b, basePEM) && bytes.Contains(b, extra1)
	})

	// Update with invalid PEM: keeps previous valid bundle.
	cm.Data["ca.pem"] = "not a pem certificate"
	if _, err := cs.CoreV1().ConfigMaps("boxe-system").Update(ctx, cm, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if b := readBundle(); !bytes.Contains(b, extra1) {
		t.Fatal("invalid PEM overwrote previous valid bundle")
	}

	// Update with valid extra2: replaces extra1.
	cm.Data["ca.pem"] = string(extra2)
	if _, err := cs.CoreV1().ConfigMaps("boxe-system").Update(ctx, cm, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	waitUpstreamCA(t, "extra2 replaced extra1", func() bool {
		b := readBundle()
		return bytes.Contains(b, basePEM) && bytes.Contains(b, extra2) && !bytes.Contains(b, extra1)
	})

	// Delete ConfigMap: reverts to base.pem only.
	if err := cs.CoreV1().ConfigMaps("boxe-system").Delete(ctx, UpstreamCAConfigMap, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	waitUpstreamCA(t, "reverted to base only", func() bool {
		b := readBundle()
		return bytes.Equal(b, basePEM)
	})
}
