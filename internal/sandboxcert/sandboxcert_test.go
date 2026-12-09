package sandboxcert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/boxeai/boxe/internal/boxex509"
	"github.com/boxeai/boxe/internal/sandboxbinding"
)

// The test vector of docs/dev/contracts/sandbox-certificate.md, copied
// verbatim, and an identity without the claim fields, which is refused.
const (
	claimedHex   = "3081960201010c0872657365617263680c0c636f64696e672d64637870380c2437333037633161322d356430652d346238652d396135312d3063386632663664316530310c2437643332613962342d316636632d346532612d386233642d3261366339653066346231328007616c6963652d31812463316131653566302d336237642d346332652d396638612d356436623763386439653033"
	claimlessHex = "30620201010c0872657365617263680c076275696c642d370c2430623565376333612d396432662d346131622d386336652d3366346135623663376430380c2434653166326133622d356336642d346537662d386139622d306331643265336634613035"
)

var (
	claimed = Identity{
		Version: 1, Namespace: "research", SandboxName: "coding-dcxp8",
		SandboxUID: "7307c1a2-5d0e-4b8e-9a51-0c8f2f6d1e01", PodUID: "7d32a9b4-1f6c-4e2a-8b3d-2a6c9e0f4b12",
		ClaimName: "alice-1", ClaimUID: "c1a1e5f0-3b7d-4c2e-9f8a-5d6b7c8d9e03",
	}
	claimless = Identity{
		Version: 1, Namespace: "research", SandboxName: "build-7",
		SandboxUID: "0b5e7c3a-9d2f-4a1b-8c6e-3f4a5b6c7d08", PodUID: "4e1f2a3b-5c6d-4e7f-8a9b-0c1d2e3f4a05",
	}
)

func TestVectors(t *testing.T) {
	for _, tc := range []struct {
		name   string
		id     Identity
		hex    string
		spiffe string
	}{
		{"claimed", claimed, claimedHex, "spiffe://boxe.local/ns/research/sandbox/alice-1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			der, err := tc.id.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(der); got != tc.hex {
				t.Fatalf("encoding\n got %s\nwant %s", got, tc.hex)
			}
			raw, _ := hex.DecodeString(tc.hex)
			got, err := Unmarshal(raw)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.id {
				t.Fatalf("decoded %+v, want %+v", got, tc.id)
			}
			id, err := got.SPIFFEID("boxe.local")
			if err != nil || id.String() != tc.spiffe {
				t.Fatalf("SPIFFE ID %v %v, want %s", id, err, tc.spiffe)
			}
		})
	}
}

func TestExtension(t *testing.T) {
	ext, err := claimed.Extension()
	if err != nil {
		t.Fatal(err)
	}
	if ext.Critical || !ext.Id.Equal(boxex509.OIDSandboxIdentity) {
		t.Fatalf("extension %v critical=%v", ext.Id, ext.Critical)
	}
	if hex.EncodeToString(ext.Value) != claimedHex {
		t.Fatal("extension value differs from the vector")
	}
}

func TestUnmarshalRejects(t *testing.T) {
	mustDER := func(v any) []byte {
		b, err := asn1.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	vec, _ := hex.DecodeString(claimedHex)
	type printable struct {
		Version     int
		Namespace   string `asn1:"printable"`
		SandboxName string `asn1:"utf8"`
		SandboxUID  string `asn1:"utf8"`
		PodUID      string `asn1:"utf8"`
	}
	type explicitEmptyClaim struct {
		Version     int
		Namespace   string `asn1:"utf8"`
		SandboxName string `asn1:"utf8"`
		SandboxUID  string `asn1:"utf8"`
		PodUID      string `asn1:"utf8"`
		ClaimName   string `asn1:"utf8,tag:0"`
		ClaimUID    string `asn1:"utf8,tag:1"`
	}
	type extraField struct {
		Identity
		Extra string `asn1:"utf8"`
	}
	with := func(f func(*Identity)) Identity { id := claimed; f(&id); return id }
	for _, tc := range []struct {
		name string
		der  []byte
	}{
		{"empty", nil},
		{"garbage", []byte{0x30, 0x03, 0x02, 0x01}},
		{"trailing bytes", append(append([]byte{}, vec...), 0x00)},
		{"version 2", mustDER(with(func(i *Identity) { i.Version = 2 }))},
		{"version 0", mustDER(with(func(i *Identity) { i.Version = 0 }))},
		{"empty namespace", mustDER(with(func(i *Identity) { i.Namespace = "" }))},
		{"empty sandboxName", mustDER(with(func(i *Identity) { i.SandboxName = "" }))},
		{"empty sandboxUID", mustDER(with(func(i *Identity) { i.SandboxUID = "" }))},
		{"empty podUID", mustDER(with(func(i *Identity) { i.PodUID = "" }))},
		{"claimName without claimUID", mustDER(with(func(i *Identity) { i.ClaimUID = "" }))},
		{"claimUID without claimName", mustDER(with(func(i *Identity) { i.ClaimName = "" }))},
		{"no claim", mustDER(with(func(i *Identity) { i.ClaimName, i.ClaimUID = "", "" }))},
		{"PrintableString namespace", mustDER(printable{1, "research", "a", "b", "c"})},
		{"explicitly empty claim fields", mustDER(explicitEmptyClaim{1, "research", "a", "b", "c", "", ""})},
		{"extra field", mustDER(extraField{claimed, "x"})},
		{"not a sequence", mustDER("research")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if id, err := Unmarshal(tc.der); err == nil {
				t.Fatalf("accepted: %+v", id)
			}
		})
	}
	// An identity without a claim is well-formed DER but names no identity.
	if id, err := Unmarshal(mustHex(claimlessHex)); err == nil {
		t.Fatalf("accepted an identity without a claim: %+v", id)
	}
	if _, err := claimless.Marshal(); err == nil {
		t.Fatal("Marshal accepted an identity without a claim")
	}
	// Marshal refuses what Unmarshal refuses.
	if _, err := with(func(i *Identity) { i.PodUID = "" }).Marshal(); err == nil {
		t.Fatal("Marshal accepted an empty podUID")
	}
}

func TestFromBinding(t *testing.T) {
	yes := true
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{
		Namespace: "research", Name: "build-7", UID: "pod-uid",
		Labels:          map[string]string{sandboxbinding.LabelClaimUID: "claim-uid"},
		Annotations:     map[string]string{sandboxbinding.AnnotationClaimName: "alice-1"},
		OwnerReferences: []metav1.OwnerReference{{APIVersion: "agents.x-k8s.io/v1beta1", Kind: "Sandbox", Name: "build-7", UID: "sbx-uid", Controller: &yes}},
	}, Status: corev1.PodStatus{Phase: corev1.PodRunning}}
	sbx := &metav1.ObjectMeta{Namespace: "research", Name: "build-7", UID: "sbx-uid", OwnerReferences: []metav1.OwnerReference{
		{APIVersion: "extensions.agents.x-k8s.io/v1beta1", Kind: "SandboxClaim", Name: "alice-1", UID: "claim-uid", Controller: &yes}}}
	b := sandboxbinding.Compute(pod, sbx, "boxe.local")
	id, err := FromBinding(b)
	if err != nil {
		t.Fatal(err)
	}
	want := Identity{Version: 1, Namespace: "research", SandboxName: "build-7", SandboxUID: "sbx-uid", PodUID: "pod-uid",
		ClaimName: "alice-1", ClaimUID: "claim-uid"}
	if id != want {
		t.Fatalf("got %+v", id)
	}
	if s, _ := id.SPIFFEID("boxe.local"); s.String() != b.SPIFFEID {
		t.Fatalf("SPIFFE ID %s differs from the binding's %s", s, b.SPIFFEID)
	}
	if _, err := FromBinding(sandboxbinding.Compute(pod, nil, "boxe.local")); err == nil {
		t.Fatal("FromBinding accepted NotSandbox")
	}
	// A Sandbox no claim owns has no identity.
	orphanPod := pod.DeepCopy()
	orphanPod.Labels, orphanPod.Annotations = nil, nil
	if _, err := FromBinding(sandboxbinding.Compute(orphanPod, &metav1.ObjectMeta{Namespace: "research", Name: "build-7", UID: "sbx-uid"}, "boxe.local")); err == nil {
		t.Fatal("FromBinding accepted a Sandbox without a claim")
	}
}

// testCA is a self-signed CA for issuing test leaves.
type testCA struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
	pool *x509.CertPool
}

func newCA(t *testing.T) *testCA {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test sandbox CA " + rand.Text()},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	p := x509.NewCertPool()
	p.AddCert(c)
	return &testCA{key, c, p}
}

func (ca *testCA) issue(t *testing.T, mutate func(*x509.Certificate)) *x509.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ext, err := claimed.Extension()
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse("spiffe://boxe.local/ns/research/sandbox/alice-1")
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		URIs: []*url.URL{u}, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, ExtraExtensions: []pkix.Extension{ext},
	}
	if mutate != nil {
		mutate(tmpl)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestVerify(t *testing.T) {
	ca := newCA(t)
	now := time.Now()
	good := ca.issue(t, nil)
	v, err := Verify([]*x509.Certificate{good}, ca.pool, "boxe.local", now)
	if err != nil {
		t.Fatal(err)
	}
	if v.Identity != claimed || v.SPIFFEID.String() != "spiffe://boxe.local/ns/research/sandbox/alice-1" {
		t.Fatalf("verified %+v", v)
	}

	uri := func(s string) func(*x509.Certificate) {
		return func(c *x509.Certificate) { u, _ := url.Parse(s); c.URIs = []*url.URL{u} }
	}
	ext := func(id Identity) func(*x509.Certificate) {
		return func(c *x509.Certificate) {
			der, _ := asn1.Marshal(id)
			c.ExtraExtensions = []pkix.Extension{{Id: boxex509.OIDSandboxIdentity, Value: der}}
		}
	}
	otherNameSAN := func(c *x509.Certificate) {
		uriName := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte("spiffe://boxe.local/ns/research/sandbox/alice-1")}
		other := asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: []byte{0x06, 0x01, 0x2a, 0xa0, 0x02, 0x0c, 0x00}}
		der, _ := asn1.Marshal([]asn1.RawValue{uriName, other})
		c.URIs = nil
		c.ExtraExtensions = append(c.ExtraExtensions, pkix.Extension{Id: oidSAN, Critical: true, Value: der})
	}
	other := newCA(t)
	cases := []struct {
		name   string
		chain  []*x509.Certificate
		roots  *x509.CertPool
		now    time.Time
		reason string
	}{
		{"no extension", []*x509.Certificate{ca.issue(t, func(c *x509.Certificate) { c.ExtraExtensions = nil })}, ca.pool, now, "missing"},
		{"version 2", []*x509.Certificate{ca.issue(t, ext(Identity{2, "research", "s", "u", "p", "alice-1", "c"}))}, ca.pool, now, "version"},
		{"claim name only", []*x509.Certificate{ca.issue(t, ext(Identity{1, "research", "s", "u", "p", "alice-1", ""}))}, ca.pool, now, "claimUID is empty"},
		{"claimed cert with direct path", []*x509.Certificate{ca.issue(t, uri("spiffe://boxe.local/ns/research/direct/coding-dcxp8"))}, ca.pool, now, "does not match"},
		{"claimless cert with a direct path", []*x509.Certificate{ca.issue(t, func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{{Id: boxex509.OIDSandboxIdentity, Value: mustHex(claimlessHex)}}
			uri("spiffe://boxe.local/ns/research/direct/build-7")(c)
		})}, ca.pool, now, "claimName is empty"},
		{"claimless cert with sandbox path", []*x509.Certificate{ca.issue(t, func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{{Id: boxex509.OIDSandboxIdentity, Value: mustHex(claimlessHex)}}
			uri("spiffe://boxe.local/ns/research/sandbox/build-7")(c)
		})}, ca.pool, now, "claimName is empty"},
		{"wrong claim name", []*x509.Certificate{ca.issue(t, uri("spiffe://boxe.local/ns/research/sandbox/bob"))}, ca.pool, now, "does not match"},
		{"wrong namespace", []*x509.Certificate{ca.issue(t, uri("spiffe://boxe.local/ns/other/sandbox/alice-1"))}, ca.pool, now, "does not match"},
		{"wrong trust domain", []*x509.Certificate{ca.issue(t, uri("spiffe://example.org/ns/research/sandbox/alice-1"))}, ca.pool, now, "does not match"},
		{"extra path segment", []*x509.Certificate{ca.issue(t, uri("spiffe://boxe.local/ns/research/sandbox/alice-1/x"))}, ca.pool, now, "does not match"},
		{"two URIs", []*x509.Certificate{ca.issue(t, func(c *x509.Certificate) {
			c.URIs = append(c.URIs, &url.URL{Scheme: "spiffe", Host: "boxe.local", Path: "/x"})
		})}, ca.pool, now, "SAN"},
		{"no SAN", []*x509.Certificate{ca.issue(t, func(c *x509.Certificate) { c.URIs = nil; c.Subject.CommonName = "x" })}, ca.pool, now, "SAN"},
		{"DNS SAN too", []*x509.Certificate{ca.issue(t, func(c *x509.Certificate) { c.DNSNames = []string{"a.example"} })}, ca.pool, now, "SAN"},
		{"IP SAN too", []*x509.Certificate{ca.issue(t, func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.IPv4(10, 0, 0, 1)} })}, ca.pool, now, "SAN"},
		{"email SAN too", []*x509.Certificate{ca.issue(t, func(c *x509.Certificate) { c.EmailAddresses = []string{"a@b.c"} })}, ca.pool, now, "SAN"},
		{"otherName SAN too", []*x509.Certificate{ca.issue(t, otherNameSAN)}, ca.pool, now, "SAN"},
		{"CA:TRUE", []*x509.Certificate{ca.issue(t, func(c *x509.Certificate) {
			c.IsCA = true
			c.KeyUsage |= x509.KeyUsageCertSign
		})}, ca.pool, now, "CA:FALSE"},
		{"no basic constraints", []*x509.Certificate{ca.issue(t, func(c *x509.Certificate) { c.BasicConstraintsValid = false })}, ca.pool, now, "CA:FALSE"},
		{"serverAuth only", []*x509.Certificate{ca.issue(t, func(c *x509.Certificate) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		})}, ca.pool, now, "chain"},
		{"other CA", []*x509.Certificate{good}, other.pool, now, "chain"},
		{"expired", []*x509.Certificate{good}, ca.pool, now.Add(2 * time.Hour), "chain"},
		{"not yet valid", []*x509.Certificate{good}, ca.pool, now.Add(-2 * time.Minute), "chain"},
		{"no chain", nil, ca.pool, now, ""},
		{"no roots", []*x509.Certificate{good}, nil, now, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Verify(tc.chain, tc.roots, "boxe.local", tc.now)
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), tc.reason) {
				t.Fatalf("error %q does not mention %q", err, tc.reason)
			}
		})
	}
	// crypto/x509 refuses to parse a certificate with a duplicated extension;
	// FromCertificate refuses one built some other way.
	dup := *good
	dup.Extensions = append(append([]pkix.Extension{}, good.Extensions...), good.Extensions...)
	if _, err := VerifyLeaf(&dup, "boxe.local"); err == nil || !strings.Contains(err.Error(), "duplicated") {
		t.Fatalf("duplicated extension: %v", err)
	}
	if _, err := VerifyLeaf(good, "Not A Domain"); err == nil {
		t.Fatal("accepted an invalid configured trust domain")
	}
}

// Intermediates are accepted even though v1 issues none.
func TestVerifyIntermediate(t *testing.T) {
	root := newCA(t)
	ikey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	itmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "intermediate"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	ider, err := x509.CreateCertificate(rand.Reader, itmpl, root.cert, &ikey.PublicKey, root.key)
	if err != nil {
		t.Fatal(err)
	}
	icert, _ := x509.ParseCertificate(ider)
	inter := &testCA{key: ikey, cert: icert}
	leaf := inter.issue(t, nil)
	if _, err := Verify([]*x509.Certificate{leaf, icert}, root.pool, "boxe.local", time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify([]*x509.Certificate{leaf}, root.pool, "boxe.local", time.Now()); err == nil {
		t.Fatal("accepted a leaf without its intermediate")
	}
}

func FuzzUnmarshal(f *testing.F) {
	for _, h := range []string{claimedHex, claimlessHex} {
		b, _ := hex.DecodeString(h)
		f.Add(b)
	}
	f.Add([]byte{0x30, 0x00})
	f.Fuzz(func(t *testing.T, der []byte) {
		id, err := Unmarshal(der)
		if err != nil {
			return
		}
		if err := id.Validate(); err != nil {
			t.Fatalf("Unmarshal accepted an invalid identity %+v: %v", id, err)
		}
		again, err := id.Marshal()
		if err != nil {
			t.Fatalf("re-marshal: %v", err)
		}
		if string(again) != string(der) {
			t.Fatalf("not canonical: %x re-encodes as %x", der, again)
		}
	})
}

func mustHex(h string) []byte {
	b, err := hex.DecodeString(h)
	if err != nil {
		panic(err)
	}
	return b
}
