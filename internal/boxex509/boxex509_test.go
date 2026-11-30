package boxex509

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/samueltorres/boxe/internal/spiffeid"
)

func TestOIDs(t *testing.T) {
	// Spelled out from docs/dev/contracts so an accidental edit fails here.
	if got := OIDComponentPodIdentity.String(); got != "1.2.840.113556.1.8000.2554.16654.59149.29108.16666.45260.11422746.8722139.2" {
		t.Fatal(got)
	}
	if got := OIDSandboxIdentity.String(); got != "1.2.840.113556.1.8000.2554.16654.59149.29108.16666.45260.11422746.8722139.1" {
		t.Fatal(got)
	}
	if got := OIDArc.String(); got != "1.2.840.113556.1.8000.2554.16654.59149.29108.16666.45260.11422746.8722139" {
		t.Fatal(got)
	}
}

var full = ComponentPodIdentity{
	Namespace: "boxe-system", ServiceAccountName: "boxe-node", ServiceAccountUID: "sa-uid",
	PodName: "boxe-node-x", PodUID: "pod-uid", NodeName: "node-1", NodeUID: "node-uid",
}

func mint(t *testing.T, uri string, exts ...pkix.Extension) *x509.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
		ExtraExtensions: exts,
	}
	if uri != "" {
		tmpl.URIs = append(tmpl.URIs, spiffeid.MustParse(uri).URL())
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

const uri = "spiffe://boxe.local/ns/boxe-system/sa/boxe-node"

func TestRoundTrip(t *testing.T) {
	ext, err := full.Extension()
	if err != nil {
		t.Fatal(err)
	}
	if ext.Critical {
		t.Fatal("extension is critical")
	}
	got, err := ComponentPodIdentityFromCertificate(mint(t, uri, ext))
	if err != nil {
		t.Fatal(err)
	}
	want := full
	want.Version = 1
	if *got != want {
		t.Fatalf("got %+v, want %+v", *got, want)
	}

	// The exact DER shape: SEQUENCE { INTEGER 1, UTF8String x7 }.
	var raw asn1.RawValue
	if _, err := asn1.Unmarshal(ext.Value, &raw); err != nil || raw.Tag != asn1.TagSequence {
		t.Fatalf("not a SEQUENCE: %v", err)
	}
	rest := raw.Bytes
	var tags []int
	for len(rest) > 0 {
		var f asn1.RawValue
		rest, err = asn1.Unmarshal(rest, &f)
		if err != nil {
			t.Fatal(err)
		}
		tags = append(tags, f.Tag)
	}
	if len(tags) != 8 || tags[0] != asn1.TagInteger {
		t.Fatalf("field tags %v", tags)
	}
	for _, tag := range tags[1:] {
		if tag != asn1.TagUTF8String {
			t.Fatalf("field tags %v", tags)
		}
	}
}

func TestRejects(t *testing.T) {
	good, _ := full.Extension()
	encode := func(v any) pkix.Extension {
		der, err := asn1.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return pkix.Extension{Id: OIDComponentPodIdentity, Value: der}
	}
	v2 := full
	v2.Version = 2
	empty := full
	empty.Version = 1
	empty.NodeUID = ""
	trailing := pkix.Extension{Id: OIDComponentPodIdentity, Value: append(append([]byte(nil), good.Value...), 0x05, 0x00)}

	for name, c := range map[string]struct {
		uri  string
		exts []pkix.Extension
		want string
	}{
		"missing":      {uri, nil, "missing"},
		"version":      {uri, []pkix.Extension{encode(v2)}, "version"},
		"empty field":  {uri, []pkix.Extension{encode(empty)}, "empty"},
		"trailing":     {uri, []pkix.Extension{trailing}, "trailing"},
		"garbage":      {uri, []pkix.Extension{{Id: OIDComponentPodIdentity, Value: []byte{1, 2, 3}}}, "component pod identity"},
		"other sa":     {"spiffe://boxe.local/ns/boxe-system/sa/boxe-identity", []pkix.Extension{good}, "SPIFFE ID"},
		"other ns":     {"spiffe://boxe.local/ns/other/sa/boxe-node", []pkix.Extension{good}, "SPIFFE ID"},
		"no SPIFFE ID": {"", []pkix.Extension{good}, "URI"},
	} {
		_, err := ComponentPodIdentityFromCertificate(mint(t, c.uri, c.exts...))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want containing %q", name, err, c.want)
		}
	}

	// Go's parser refuses duplicate extensions; build the certificate by hand.
	dup := &x509.Certificate{Extensions: []pkix.Extension{good, good}}
	if _, err := ComponentPodIdentityFromCertificate(dup); err == nil || !strings.Contains(err.Error(), "duplicated") {
		t.Errorf("duplicate: err = %v", err)
	}

	if _, err := (ComponentPodIdentity{Namespace: "x"}).Extension(); err == nil {
		t.Error("incomplete identity encoded")
	}
}
