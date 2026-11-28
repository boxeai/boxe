package gatescan

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

func random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// scanAll runs the engine over data in chunks small enough that findings
// straddle chunk boundaries.
func scanAll(t *testing.T, ns []Needle, data []byte) Report {
	t.Helper()
	e := NewEngine(ns)
	p := NewPool(e)
	if _, err := p.stream(bytes.NewReader(data), 0, int64(len(data)), "mem", func(off int64) string { return "x" }); err != nil {
		t.Fatal(err)
	}
	p.Close()
	return e.Report()
}

func count(r Report, kind, idPrefix string) int {
	n := 0
	for _, f := range r.Findings {
		if f.Kind == kind && strings.HasPrefix(f.ID, idPrefix) {
			n += f.Count
		}
	}
	return n
}

func TestFindsEveryEncodingAndShape(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: "t"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	p8, _ := x509.MarshalPKCS8PrivateKey(key)
	sec1, _ := x509.MarshalECPrivateKey(key)
	secret := random(700)
	jwt := "eyJhbGciOiJSUzI1NiJ9." + base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"https://kubernetes.default.svc.cluster.local","sub":"x"}`)) + "." + strings.Repeat("A", 40)

	var data []byte
	add := func(b []byte) { data = append(append(data, random(5000)...), b...) }
	add(secret)
	add(pem.EncodeToMemory(&pem.Block{Type: "SECRET", Bytes: secret}))
	add([]byte(base64.StdEncoding.EncodeToString(secret)))
	add([]byte(hex.EncodeToString(secret)))
	add(der)
	add(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	add(p8)
	add(sec1)
	add(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p8}))
	add([]byte(jwt))
	add(nil)
	// Repeat across many chunk boundaries.
	for len(data) < 3*chunkSize {
		data = append(data, data...)
	}

	ns := Needles("s", secret)
	r := scanAll(t, ns, data)
	for _, enc := range []string{"s raw@", "s b64@0", "s b64w64@", "s b64w76@", "s hex@"} {
		if count(r, "needle", enc) == 0 {
			t.Errorf("no hit for %s", enc)
		}
	}
	spki, _ := SPKIHash(&key.PublicKey)
	if count(r, "private-key", spki) == 0 {
		t.Errorf("key not found: %+v", r.Findings)
	}
	certSum := hexSHA(der)
	if count(r, "certificate", certSum) == 0 {
		t.Errorf("certificate not found")
	}
	if count(r, "jwt", "") == 0 {
		t.Errorf("jwt not found")
	}
	// Each occurrence is reported once, whatever the chunking.
	copies := bytes.Count(data, secret[:32])
	if got := count(r, "needle", "s raw@0"); got != copies {
		t.Errorf("raw@0 hits %d, want %d", got, copies)
	}
	if got := count(r, "certificate", certSum); got != 2*copies {
		t.Errorf("certificate hits %d, want %d (der and pem)", got, 2*copies)
	}
}

func TestNoFalseHits(t *testing.T) {
	r := scanAll(t, Needles("s", random(500)), random(2*chunkSize))
	for _, f := range r.Findings {
		if f.Kind == "needle" {
			t.Errorf("false hit %+v", f)
		}
	}
}

func hexSHA(b []byte) string {
	e := NewNeedle("", b)
	return e.SHA256
}

func TestSecretNeedlesSkipPublicParts(t *testing.T) {
	public, secret := random(200), random(40)
	blob := append(append([]byte(nil), public...), secret...)
	ns := SecretNeedles("s", blob, [][2]int{{len(public), len(blob)}})
	// Only the public part, in every encoding: nothing may match.
	data := append(append(append([]byte(nil), public...), base64.StdEncoding.EncodeToString(public)...), hex.EncodeToString(public)...)
	if r := scanAll(t, ns, data); count(r, "needle", "") != 0 {
		t.Errorf("public part matched: %+v", r.Findings)
	}
	// The whole blob, PEM-wrapped: the secret part's windows match.
	r := scanAll(t, ns, append(blob, pem.EncodeToMemory(&pem.Block{Type: "X", Bytes: blob})...))
	for _, enc := range []string{"s raw@", "s b64w64@"} {
		if count(r, "needle", enc) == 0 {
			t.Errorf("no hit for %s", enc)
		}
	}
}
