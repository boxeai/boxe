// Package podcert implements boxe's PodCertificate signer: it issues component
// certificates carrying spiffe://<trust-domain>/ns/<ns>/sa/<sa> for
// PodCertificateRequests (certificates.k8s.io/v1) addressed to its signer
// name, and publishes the CA pool's roots as a ClusterTrustBundle.
//
// The shape (informer, work queue, separate trust bundle reconciliation)
// follows Substrate's cmd/podcertcontroller, rewritten for the v1 API.
package podcert

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/url"
	"time"

	certsv1 "k8s.io/api/certificates/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/samueltorres/boxe/internal/boxex509"
	"github.com/samueltorres/boxe/internal/localca"
	"github.com/samueltorres/boxe/internal/spiffeid"
)

// SignerName is the signer boxe components request certificates from.
const SignerName = "boxe.dev/component-identity"

// TrustBundleName is the ClusterTrustBundle holding the signer's roots. A
// signer-linked bundle's name must start with the signer name, "/" replaced
// by ":".
const TrustBundleName = "boxe.dev:component-identity:primary"

const (
	// MinLifetime is the shortest certificate kube-apiserver accepts.
	MinLifetime = time.Hour
	// MaxLifetime is the contract's cap (docs/dev/contracts/component-certificate.md).
	MaxLifetime = 24 * time.Hour
	// MinRefreshDelay is how long after notBefore beginRefreshAt must at
	// least be, as kube-apiserver validates it.
	MinRefreshDelay = 10 * time.Minute
	// backdate absorbs clock skew between the signer and peers.
	backdate = time.Minute
	// defaultRequestedLifetime is what kube-apiserver defaults
	// maxExpirationSeconds to.
	defaultRequestedLifetime = 24 * time.Hour
)

// Issuer turns a PodCertificateRequest into the status that answers it.
type Issuer struct {
	TrustDomain string
	// MaxLifetime caps the certificate lifetime below what the pod asks for.
	MaxLifetime time.Duration
	// RefreshFraction places beginRefreshAt at this fraction of the lifetime
	// after notBefore, clamped to no earlier than MinRefreshDelay after
	// notBefore and no later than one minute before notAfter. 0 means "as
	// early as the API allows".
	RefreshFraction float64
	Now             func() time.Time
}

// Validate checks the issuer's configuration.
func (is *Issuer) Validate() error {
	if err := spiffeid.ValidateTrustDomain(is.TrustDomain); err != nil {
		return err
	}
	if is.MaxLifetime < MinLifetime || is.MaxLifetime > MaxLifetime {
		return fmt.Errorf("max lifetime %s must be between %s (API minimum) and %s (contract maximum)", is.MaxLifetime, MinLifetime, MaxLifetime)
	}
	if is.RefreshFraction < 0 || is.RefreshFraction >= 1 {
		return fmt.Errorf("refresh fraction %v must be in [0, 1)", is.RefreshFraction)
	}
	return nil
}

// RequestError is a request the signer will never issue for. The controller
// answers it with a terminal condition instead of retrying.
type RequestError struct {
	Type    string // certsv1.PodCertificateRequestConditionTypeDenied or ...Failed
	Reason  string
	Message string
}

func (e *RequestError) Error() string { return e.Reason + ": " + e.Message }

// Issue signs a certificate for pcr with pool's active CA and returns the
// status to write. A *RequestError means the request must be denied or failed;
// any other error is transient.
func (is *Issuer) Issue(pcr *certsv1.PodCertificateRequest, pool *localca.Pool) (*certsv1.PodCertificateRequestStatus, error) {
	if pcr.Spec.SignerName != SignerName {
		return nil, fmt.Errorf("signer %q is not %q", pcr.Spec.SignerName, SignerName)
	}
	if pool == nil {
		return nil, localca.ErrNoPool
	}

	// The kubelet sends a stub PKCS#10 request. kube-apiserver checks its
	// self-signature at admission; checking it again costs nothing. Only the
	// public key is used: the identity comes from the attested spec.
	csr, err := x509.ParseCertificateRequest(pcr.Spec.StubPKCS10Request)
	if err != nil {
		return nil, &RequestError{Type: certsv1.PodCertificateRequestConditionTypeDenied, Reason: "InvalidRequest", Message: "stub PKCS#10 request does not parse: " + err.Error()}
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, &RequestError{Type: certsv1.PodCertificateRequestConditionTypeDenied, Reason: "InvalidRequest", Message: "stub PKCS#10 request signature (proof of possession) is invalid: " + err.Error()}
	}

	// The contract's verifiers accept ECDSA P-256 and Ed25519 only; the v1
	// API says to deny other key types with reason UnsupportedKeyType.
	switch k := csr.PublicKey.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			return nil, unsupportedKey(k.Curve.Params().Name)
		}
	case ed25519.PublicKey:
	default:
		return nil, unsupportedKey(fmt.Sprintf("%T", k))
	}

	id, err := spiffeid.Component(is.TrustDomain, pcr.Namespace, pcr.Spec.ServiceAccountName)
	if err != nil {
		return nil, &RequestError{Type: certsv1.PodCertificateRequestConditionTypeDenied, Reason: "InvalidIdentity", Message: err.Error()}
	}

	ca, err := pool.Active()
	if err != nil {
		return nil, err
	}

	lifetime := defaultRequestedLifetime
	if pcr.Spec.MaxExpirationSeconds != nil {
		lifetime = time.Duration(*pcr.Spec.MaxExpirationSeconds) * time.Second
	}
	lifetime = min(lifetime, is.MaxLifetime)

	// Certificates carry second precision, and status times must equal the
	// leaf's exactly.
	now := is.now()
	notBefore := now.Add(-backdate).Truncate(time.Second)
	notAfter := notBefore.Add(lifetime)
	if caEnd := ca.RootCertificate.NotAfter; notAfter.After(caEnd) {
		notAfter = caEnd.Truncate(time.Second)
	}
	if notAfter.Sub(notBefore) < MinLifetime {
		return nil, &RequestError{Type: certsv1.PodCertificateRequestConditionTypeFailed, Reason: "CAExpiring",
			Message: fmt.Sprintf("active CA %q expires at %s, too soon for a certificate of at least %s", ca.ID, ca.RootCertificate.NotAfter.Format(time.RFC3339), MinLifetime)}
	}
	refresh := is.refreshAt(notBefore, notAfter)

	podExt, err := boxex509.ComponentPodIdentity{
		Namespace:          pcr.Namespace,
		ServiceAccountName: pcr.Spec.ServiceAccountName,
		ServiceAccountUID:  string(pcr.Spec.ServiceAccountUID),
		PodName:            pcr.Spec.PodName,
		PodUID:             string(pcr.Spec.PodUID),
		NodeName:           string(pcr.Spec.NodeName),
		NodeUID:            string(pcr.Spec.NodeUID),
	}.Extension()
	if err != nil {
		return nil, &RequestError{Type: certsv1.PodCertificateRequestConditionTypeDenied, Reason: "InvalidIdentity", Message: err.Error()}
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		// A random subject, so that no consumer is tempted to authorise on it;
		// the SPIFFE ID in the URI SAN is the identity.
		Subject:               pkix.Name{CommonName: rand.Text()},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		URIs:                  []*url.URL{id.URL()},
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		ExtraExtensions:       []pkix.Extension{podExt},
	}
	chain, err := pool.CreateCertificate(template, csr.PublicKey)
	if err != nil {
		return nil, err
	}
	var chainPEM bytes.Buffer
	for _, der := range chain {
		_ = pem.Encode(&chainPEM, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	}

	return &certsv1.PodCertificateRequestStatus{
		Conditions: []metav1.Condition{{
			Type:               certsv1.PodCertificateRequestConditionTypeIssued,
			Status:             metav1.ConditionTrue,
			Reason:             "Issued",
			Message:            fmt.Sprintf("issued %s by CA %q", id, ca.ID),
			LastTransitionTime: metav1.NewTime(now),
		}},
		CertificateChain: chainPEM.String(),
		NotBefore:        &metav1.Time{Time: notBefore},
		BeginRefreshAt:   &metav1.Time{Time: refresh},
		NotAfter:         &metav1.Time{Time: notAfter},
	}, nil
}

func unsupportedKey(what string) *RequestError {
	return &RequestError{Type: certsv1.PodCertificateRequestConditionTypeDenied, Reason: certsv1.PodCertificateRequestConditionUnsupportedKeyType,
		Message: "key type " + what + " is not supported; use ECDSAP256 or ED25519"}
}

func (is *Issuer) refreshAt(notBefore, notAfter time.Time) time.Time {
	lifetime := notAfter.Sub(notBefore)
	r := notBefore.Add(time.Duration(float64(lifetime) * is.RefreshFraction))
	if earliest := notBefore.Add(MinRefreshDelay); r.Before(earliest) {
		r = earliest
	}
	if latest := notAfter.Add(-time.Minute); r.After(latest) {
		r = latest
	}
	return r.Truncate(time.Second)
}

func (is *Issuer) now() time.Time {
	if is.Now != nil {
		return is.Now()
	}
	return time.Now()
}

// TerminalStatus is the status answering a RequestError.
func TerminalStatus(e *RequestError, now time.Time) *certsv1.PodCertificateRequestStatus {
	return &certsv1.PodCertificateRequestStatus{
		Conditions: []metav1.Condition{{
			Type:               e.Type,
			Status:             metav1.ConditionTrue,
			Reason:             e.Reason,
			Message:            e.Message,
			LastTransitionTime: metav1.NewTime(now),
		}},
	}
}

// IsFinished reports whether pcr already carries a terminal condition.
func IsFinished(pcr *certsv1.PodCertificateRequest) bool {
	for _, c := range pcr.Status.Conditions {
		switch c.Type {
		case certsv1.PodCertificateRequestConditionTypeIssued,
			certsv1.PodCertificateRequestConditionTypeDenied,
			certsv1.PodCertificateRequestConditionTypeFailed:
			return true
		}
	}
	return false
}
