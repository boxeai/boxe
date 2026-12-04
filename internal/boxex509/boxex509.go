// Package boxex509 holds boxe's private X.509 extensions and their OIDs, as
// defined in docs/dev/contracts/component-certificate.md and
// docs/dev/contracts/sandbox-certificate.md. Every OID boxe uses lives here.
package boxex509

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"

	"github.com/samueltorres/boxe/internal/spiffeid"
)

// The boxe arc is provisional: a GUID-derived OID under
// 1.2.840.113556.1.8000.2554, to be replaced by an IANA Private Enterprise
// Number arc (1.3.6.1.4.1.<PEN>) before v1. OIDArc is the only place it is
// written; every boxe OID is derived from it.
var (
	// OIDArc is boxe's private arc (GUID 410ee70d-71b4-411a-b0cc-ae4c1a8516db).
	OIDArc = asn1.ObjectIdentifier{1, 2, 840, 113556, 1, 8000, 2554, 16654, 59149, 29108, 16666, 45260, 11422746, 8722139}
	// OIDSandboxIdentity is the Sandbox identity extension (<arc>.1).
	OIDSandboxIdentity = underArc(1)
	// OIDComponentPodIdentity is the component pod identity extension (<arc>.2).
	OIDComponentPodIdentity = underArc(2)
)

func underArc(n int) asn1.ObjectIdentifier {
	return append(append(asn1.ObjectIdentifier(nil), OIDArc...), n)
}

// ComponentPodIdentityVersion is the only version defined.
const ComponentPodIdentityVersion = 1

// ComponentPodIdentity is the value of the component pod identity extension:
// the facts kube-apiserver attests in a PodCertificateRequest.
//
//	ComponentPodIdentity ::= SEQUENCE {
//	  version             INTEGER,     -- 1
//	  namespace           UTF8String,  -- PCR metadata.namespace
//	  serviceAccountName  UTF8String,  -- spec.serviceAccountName
//	  serviceAccountUID   UTF8String,  -- spec.serviceAccountUID
//	  podName             UTF8String,  -- spec.podName
//	  podUID              UTF8String,  -- spec.podUID
//	  nodeName            UTF8String,  -- spec.nodeName
//	  nodeUID             UTF8String   -- spec.nodeUID
//	}
type ComponentPodIdentity struct {
	Version            int
	Namespace          string `asn1:"utf8"`
	ServiceAccountName string `asn1:"utf8"`
	ServiceAccountUID  string `asn1:"utf8"`
	PodName            string `asn1:"utf8"`
	PodUID             string `asn1:"utf8"`
	NodeName           string `asn1:"utf8"`
	NodeUID            string `asn1:"utf8"`
}

func (p *ComponentPodIdentity) validate() error {
	if p.Version != ComponentPodIdentityVersion {
		return fmt.Errorf("component pod identity: unknown version %d", p.Version)
	}
	for name, v := range map[string]string{
		"namespace": p.Namespace, "serviceAccountName": p.ServiceAccountName, "serviceAccountUID": p.ServiceAccountUID,
		"podName": p.PodName, "podUID": p.PodUID, "nodeName": p.NodeName, "nodeUID": p.NodeUID,
	} {
		if v == "" {
			return fmt.Errorf("component pod identity: %s is empty", name)
		}
	}
	return nil
}

// Extension encodes p as a non-critical extension. Version is set to 1.
func (p ComponentPodIdentity) Extension() (pkix.Extension, error) {
	p.Version = ComponentPodIdentityVersion
	if err := p.validate(); err != nil {
		return pkix.Extension{}, err
	}
	der, err := asn1.Marshal(p)
	if err != nil {
		return pkix.Extension{}, err
	}
	// Not critical: BoringSSL rejects unknown critical extensions.
	return pkix.Extension{Id: OIDComponentPodIdentity, Critical: false, Value: der}, nil
}

// ComponentPodIdentityFromCertificate decodes and checks the extension of a
// component certificate. It fails if the extension is missing, duplicated,
// of an unknown version, has an empty field or trailing bytes, is not in
// the canonical DER form (UTF8Strings only), or names a
// namespace or service account other than the certificate's SPIFFE ID; the
// contract says a verifier then treats the caller as unauthenticated.
func ComponentPodIdentityFromCertificate(cert *x509.Certificate) (*ComponentPodIdentity, error) {
	var found []pkix.Extension
	for _, e := range cert.Extensions {
		if e.Id.Equal(OIDComponentPodIdentity) {
			found = append(found, e)
		}
	}
	switch len(found) {
	case 0:
		return nil, errors.New("component pod identity extension missing")
	case 1:
	default:
		return nil, errors.New("component pod identity extension duplicated")
	}
	p := &ComponentPodIdentity{}
	rest, err := asn1.Unmarshal(found[0].Value, p)
	if err != nil {
		return nil, fmt.Errorf("component pod identity: %w", err)
	}
	if len(rest) != 0 {
		return nil, errors.New("component pod identity: trailing bytes")
	}
	if err := p.validate(); err != nil {
		return nil, err
	}
	// Only the DER Extension produces: asn1.Unmarshal also takes other
	// string types (PrintableString, IA5String, ...) for a string field.
	if again, err := asn1.Marshal(*p); err != nil || !bytes.Equal(again, found[0].Value) {
		return nil, errors.New("component pod identity: not in canonical DER form")
	}
	id, err := spiffeid.FromCertificate(cert)
	if err != nil {
		return nil, err
	}
	if want := "/ns/" + p.Namespace + "/sa/" + p.ServiceAccountName; id.Path != want {
		return nil, fmt.Errorf("component pod identity names %s/%s but the SPIFFE ID is %s", p.Namespace, p.ServiceAccountName, id)
	}
	return p, nil
}
