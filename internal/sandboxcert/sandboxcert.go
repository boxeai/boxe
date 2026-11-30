// Package sandboxcert is the Sandbox Certificate of
// docs/dev/contracts/sandbox-certificate.md: the Sandbox identity extension's
// encoder and strict decoder, the SPIFFE ID a certificate must carry, and the
// verifier rules the Egress Gateway (P1.9) and the Tunnel in boxe-node (P1.7)
// apply. boxe-identity (P1.5) issues certificates with it.
package sandboxcert

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/samueltorres/boxe/internal/boxex509"
	"github.com/samueltorres/boxe/internal/sandboxbinding"
	"github.com/samueltorres/boxe/internal/spiffeid"
)

// Version is the only version of the extension defined.
const Version = 1

// Identity is the value of the Sandbox identity extension.
//
//	SandboxIdentity ::= SEQUENCE {
//	  version      INTEGER,                         -- 1
//	  namespace    UTF8String,
//	  sandboxName  UTF8String,
//	  sandboxUID   UTF8String,
//	  podUID       UTF8String,
//	  claimName    [0] IMPLICIT UTF8String OPTIONAL,
//	  claimUID     [1] IMPLICIT UTF8String OPTIONAL
//	}
//
// ClaimName and ClaimUID are both empty for a Sandbox created without a claim.
// Identity is comparable: two values name the same Sandbox instance and pod
// exactly when they are ==.
type Identity struct {
	Version     int
	Namespace   string `asn1:"utf8"`
	SandboxName string `asn1:"utf8"`
	SandboxUID  string `asn1:"utf8"`
	PodUID      string `asn1:"utf8"`
	ClaimName   string `asn1:"optional,utf8,tag:0"`
	ClaimUID    string `asn1:"optional,utf8,tag:1"`
}

// FromBinding returns the identity a certificate for a Claimed or Direct
// binding carries. It fails for any other state.
func FromBinding(b sandboxbinding.Binding) (Identity, error) {
	if !b.State.HasIdentity() {
		return Identity{}, fmt.Errorf("binding state %s has no identity", b.State)
	}
	id := Identity{
		Version:     Version,
		Namespace:   b.Namespace,
		SandboxName: b.SandboxName,
		SandboxUID:  string(b.SandboxUID),
		PodUID:      string(b.PodUID),
		ClaimName:   b.ClaimName,
		ClaimUID:    string(b.ClaimUID),
	}
	return id, id.Validate()
}

// Claimed reports whether the identity names a claim.
func (id Identity) Claimed() bool { return id.ClaimName != "" }

// Validate checks the rules that do not involve the certificate: version 1,
// the four required fields non-empty, and the claim fields both set or both
// empty.
func (id Identity) Validate() error {
	if id.Version != Version {
		return fmt.Errorf("sandbox identity: unknown version %d", id.Version)
	}
	for name, v := range map[string]string{
		"namespace": id.Namespace, "sandboxName": id.SandboxName, "sandboxUID": id.SandboxUID, "podUID": id.PodUID,
	} {
		if v == "" {
			return fmt.Errorf("sandbox identity: %s is empty", name)
		}
	}
	if (id.ClaimName == "") != (id.ClaimUID == "") {
		return errors.New("sandbox identity: claimName and claimUID must be both present or both absent")
	}
	return nil
}

// Marshal returns the extension value (DER). It fails if the identity is not
// valid.
func (id Identity) Marshal() ([]byte, error) {
	if err := id.Validate(); err != nil {
		return nil, err
	}
	return asn1.Marshal(id)
}

// Extension returns the identity as the certificate extension: the contract's
// OID, non-critical (BoringSSL rejects unknown critical extensions).
func (id Identity) Extension() (pkix.Extension, error) {
	der, err := id.Marshal()
	if err != nil {
		return pkix.Extension{}, err
	}
	return pkix.Extension{Id: boxex509.OIDSandboxIdentity, Critical: false, Value: der}, nil
}

// Unmarshal decodes an extension value. Only the canonical DER encoding of a
// valid identity is accepted: no trailing bytes, no other string types, no
// empty optional fields, nothing Marshal would not produce byte for byte.
func Unmarshal(der []byte) (Identity, error) {
	var id Identity
	rest, err := asn1.Unmarshal(der, &id)
	if err != nil {
		return Identity{}, fmt.Errorf("sandbox identity: %w", err)
	}
	if len(rest) != 0 {
		return Identity{}, errors.New("sandbox identity: trailing bytes")
	}
	if err := id.Validate(); err != nil {
		return Identity{}, err
	}
	again, err := asn1.Marshal(id)
	if err != nil || !bytes.Equal(again, der) {
		return Identity{}, errors.New("sandbox identity: not in canonical DER form")
	}
	return id, nil
}

// SPIFFEID returns the SPIFFE ID a certificate with this identity must carry:
// spiffe://<td>/ns/<namespace>/sandbox/<claimName> when claimed, and
// spiffe://<td>/ns/<namespace>/direct/<sandboxName> otherwise.
func (id Identity) SPIFFEID(trustDomain string) (spiffeid.ID, error) {
	if err := spiffeid.ValidateTrustDomain(trustDomain); err != nil {
		return spiffeid.ID{}, err
	}
	kind, name := "direct", id.SandboxName
	if id.Claimed() {
		kind, name = "sandbox", id.ClaimName
	}
	// Parse checks that namespace and name are valid path segments.
	return spiffeid.Parse("spiffe://" + trustDomain + "/ns/" + id.Namespace + "/" + kind + "/" + name)
}

// FromCertificate returns the identity in a certificate's one Sandbox identity
// extension. It fails if there is none, more than one, or it does not decode.
// It checks nothing else; Verify and VerifyLeaf do.
func FromCertificate(cert *x509.Certificate) (Identity, error) {
	var found []pkix.Extension
	for _, e := range cert.Extensions {
		if e.Id.Equal(boxex509.OIDSandboxIdentity) {
			found = append(found, e)
		}
	}
	switch len(found) {
	case 0:
		return Identity{}, errors.New("sandbox identity extension missing")
	case 1:
	default:
		return Identity{}, errors.New("sandbox identity extension duplicated")
	}
	return Unmarshal(found[0].Value)
}

// Verified is what a valid Sandbox Certificate names.
type Verified struct {
	Identity Identity
	SPIFFEID spiffeid.ID
}

var oidSAN = asn1.ObjectIdentifier{2, 5, 29, 17}

// VerifyLeaf applies verifier rules 1 to 4 of the contract to a leaf whose
// chain and validity period have already been checked (Envoy does that on the
// gateway): the extension, the claim fields, the SPIFFE ID and the SAN, CA and
// extended key usage rules. Any error means the certificate is refused.
func VerifyLeaf(leaf *x509.Certificate, trustDomain string) (Verified, error) {
	if leaf == nil {
		return Verified{}, errors.New("no certificate")
	}
	// Rules 1 and 2.
	id, err := FromCertificate(leaf)
	if err != nil {
		return Verified{}, err
	}
	// Rule 3.
	want, err := id.SPIFFEID(trustDomain)
	if err != nil {
		return Verified{}, fmt.Errorf("sandbox identity names no valid SPIFFE ID: %w", err)
	}
	if err := onlyOneURISAN(leaf); err != nil {
		return Verified{}, err
	}
	got, err := spiffeid.FromCertificate(leaf)
	if err != nil {
		return Verified{}, err
	}
	if got != want {
		return Verified{}, fmt.Errorf("SPIFFE ID %s does not match the sandbox identity (want %s)", got, want)
	}
	// Rule 4.
	if !leaf.BasicConstraintsValid || leaf.IsCA {
		return Verified{}, errors.New("certificate is not CA:FALSE")
	}
	if !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		return Verified{}, errors.New("extended key usage lacks clientAuth")
	}
	return Verified{Identity: id, SPIFFEID: got}, nil
}

// Verify applies every verifier rule of the contract: VerifyLeaf, and the
// chain (leaf first, then any intermediates) verifying to roots, the Sandbox
// identity trust bundle, for client authentication at time now.
func Verify(chain []*x509.Certificate, roots *x509.CertPool, trustDomain string, now time.Time) (Verified, error) {
	if len(chain) == 0 {
		return Verified{}, errors.New("no certificate")
	}
	if roots == nil {
		return Verified{}, errors.New("no trust bundle")
	}
	leaf := chain[0]
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	// Rule 5.
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return Verified{}, fmt.Errorf("sandbox certificate chain: %w", err)
	}
	return VerifyLeaf(leaf, trustDomain)
}

// onlyOneURISAN checks the raw SAN extension: exactly one, holding exactly one
// GeneralName, a URI. crypto/x509 drops SAN types it does not model (otherName,
// directoryName, ...), so its parsed fields alone cannot show their absence.
func onlyOneURISAN(cert *x509.Certificate) error {
	var san []pkix.Extension
	for _, e := range cert.Extensions {
		if e.Id.Equal(oidSAN) {
			san = append(san, e)
		}
	}
	if len(san) != 1 {
		return fmt.Errorf("certificate has %d SAN extensions, want 1", len(san))
	}
	var names []asn1.RawValue
	rest, err := asn1.Unmarshal(san[0].Value, &names)
	if err != nil || len(rest) != 0 {
		return errors.New("malformed SAN extension")
	}
	const uriTag = 6
	if len(names) != 1 || names[0].Class != asn1.ClassContextSpecific || names[0].Tag != uriTag {
		return errors.New("SAN must be exactly one URI and nothing else")
	}
	return nil
}
