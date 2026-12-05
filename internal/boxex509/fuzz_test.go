package boxex509

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"net/url"
	"testing"

	"github.com/samueltorres/boxe/internal/spiffeid"
)

// FuzzComponentPodIdentity feeds arbitrary extension values and URI SANs to
// the decoder a component verifier runs on a peer's certificate. Accepted
// input must be a valid identity naming the certificate's SPIFFE ID, and
// exactly the bytes Extension produces for it (the contract's DER, with no
// other string types or encodings).
func FuzzComponentPodIdentity(f *testing.F) {
	ext, err := full.Extension()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(ext.Value, uri)
	f.Add(ext.Value, "spiffe://boxe.local/ns/boxe-system/sa/other")
	f.Add(ext.Value[:len(ext.Value)-1], uri)
	f.Add(append(bytes.Clone(ext.Value), 0), uri)
	f.Add([]byte{0x30, 0x00}, uri)
	// testdata/fuzz/FuzzComponentPodIdentity holds a fuzzing finding: a
	// PrintableString namespace was accepted.
	f.Fuzz(func(t *testing.T, value []byte, rawURI string) {
		u, err := url.Parse(rawURI)
		if err != nil {
			return
		}
		cert := &x509.Certificate{URIs: []*url.URL{u}, Extensions: []pkix.Extension{{Id: OIDComponentPodIdentity, Value: value}}}
		p, err := ComponentPodIdentityFromCertificate(cert)
		if err != nil {
			return
		}
		if err := p.validate(); err != nil {
			t.Fatalf("accepted an invalid identity %+v: %v", p, err)
		}
		id, err := spiffeid.FromCertificate(cert)
		if err != nil || id.Path != "/ns/"+p.Namespace+"/sa/"+p.ServiceAccountName {
			t.Fatalf("accepted %+v for SPIFFE ID %q (%v)", p, rawURI, err)
		}
		again, err := p.Extension()
		if err != nil {
			t.Fatalf("re-encode: %v", err)
		}
		if !bytes.Equal(again.Value, value) {
			t.Fatalf("not canonical: %x re-encodes as %x", value, again.Value)
		}
		// A second copy of the extension is always refused.
		cert.Extensions = append(cert.Extensions, cert.Extensions[0])
		if _, err := ComponentPodIdentityFromCertificate(cert); err == nil {
			t.Fatal("accepted a duplicated extension")
		}
	})
}

// TestComponentPodIdentityCanonical is the regression for a fuzzing finding
// (also testdata/fuzz/FuzzComponentPodIdentity): the decoder accepted a
// PrintableString where the contract has a UTF8String, so one identity had
// several accepted encodings.
func TestComponentPodIdentityCanonical(t *testing.T) {
	ext, err := full.Extension()
	if err != nil {
		t.Fatal(err)
	}
	if ext.Value[5] != 0x0c {
		t.Fatalf("namespace tag %#x, want UTF8String", ext.Value[5])
	}
	alt := bytes.Clone(ext.Value)
	alt[5] = 0x13 // PrintableString
	if _, err := ComponentPodIdentityFromCertificate(mint(t, uri, pkix.Extension{Id: OIDComponentPodIdentity, Value: alt})); err == nil {
		t.Fatal("accepted a PrintableString namespace")
	}
	if _, err := ComponentPodIdentityFromCertificate(mint(t, uri, ext)); err != nil {
		t.Fatal(err)
	}
}
