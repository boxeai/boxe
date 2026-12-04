// Package tunneltest has test doubles for the Tunnel's two peers: an
// identity service that issues Sandbox Certificates to the profile from a
// test CA, and an egress gateway that accepts the Tunnel's CONNECTs the way
// docs/dev/contracts/tunnel-to-gateway.md describes (verifying the Sandbox
// Certificate with sandboxcert.Verify) and records what it received. The
// gateway also runs on the cluster for the e2e suite
// (test/e2e/tunnel/gateway).
package tunneltest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/url"
	"sync"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	identityv1 "github.com/samueltorres/boxe/api/proto/boxe/identity/v1"
	"github.com/samueltorres/boxe/internal/sandboxcert"
	"github.com/samueltorres/boxe/internal/spiffeid"
)

// CA is a test certificate authority.
type CA struct {
	Cert *x509.Certificate
	Key  *ecdsa.PrivateKey
}

// NewCA returns a self-signed P-256 CA.
func NewCA(name string) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		SubjectKeyId: []byte(name),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &CA{Cert: cert, Key: key}, nil
}

// Pool returns a pool holding only the CA.
func (ca *CA) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.Cert)
	return p
}

func serial() *big.Int {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[0] &= 0x7f
	b[15] |= 1
	return new(big.Int).SetBytes(b)
}

// ComponentCert issues a server and client certificate for a component
// SPIFFE ID (no pod identity extension: the Tunnel does not read it).
func (ca *CA) ComponentCert(id spiffeid.ID) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial(), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		URIs: []*url.URL{id.URL()}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, &key.PublicKey, ca.Key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}

// Identity is what the test identity service knows about one pod: the
// Sandbox identity a certificate for it carries.
type Identity = sandboxcert.Identity

// Issuer is a test identity service. For each request it looks up the pod by
// namespace/name, checks the pod UID, and signs the CSR's key with the
// profile's fields; Lifetime and the hooks shape its answers.
type Issuer struct {
	CA          *CA
	TrustDomain string
	// Lifetime of issued certificates (default 60 minutes). notBefore is
	// backdated by Backdate (default 0 here, to keep short lifetimes short).
	Lifetime time.Duration
	Backdate time.Duration
	// Now is the issuer's clock (default time.Now).
	Now func() time.Time

	mu    sync.Mutex
	pods  map[string]Identity // namespace/name
	calls map[string]int      // pod UID
	// Refuse, if set, may refuse a request (return a status error) given
	// the pod UID and how many requests for it came before.
	Refuse func(podUID string, n int) error
	// Tamper, if set, edits a response before it is returned.
	Tamper func(*identityv1.MintSandboxCertificateResponse)
}

// SetPod registers or replaces the identity of a pod.
func (i *Issuer) SetPod(id Identity) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.pods == nil {
		i.pods = map[string]Identity{}
	}
	i.pods[id.Namespace+"/"+id.SandboxName] = id
}

// Calls returns how many requests came for a pod UID.
func (i *Issuer) Calls(podUID string) int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.calls[podUID]
}

// Refusal builds a refusal as boxe-identity sends it.
func Refusal(code codes.Code, reason identityv1.FailureReason) error {
	st := status.New(code, reason.String())
	st, _ = st.WithDetails(&errdetails.ErrorInfo{Domain: "identity.boxe.dev", Reason: reason.String()})
	return st.Err()
}

// MintSandboxCertificate implements tunnel.Issuer.
func (i *Issuer) MintSandboxCertificate(_ context.Context, req *identityv1.MintSandboxCertificateRequest, _ ...grpc.CallOption) (*identityv1.MintSandboxCertificateResponse, error) {
	i.mu.Lock()
	if i.calls == nil {
		i.calls = map[string]int{}
	}
	n := i.calls[req.PodUid]
	i.calls[req.PodUid]++
	id, ok := i.pods[req.PodNamespace+"/"+req.PodName]
	refuse, tamper := i.Refuse, i.Tamper
	i.mu.Unlock()
	if refuse != nil {
		if err := refuse(req.PodUid, n); err != nil {
			return nil, err
		}
	}
	if !ok {
		return nil, Refusal(codes.NotFound, identityv1.FailureReason_POD_NOT_FOUND)
	}
	if id.PodUID != req.PodUid {
		return nil, Refusal(codes.Aborted, identityv1.FailureReason_POD_UID_MISMATCH)
	}
	csr, err := x509.ParseCertificateRequest(req.CertificateSigningRequest)
	if err != nil || csr.CheckSignature() != nil {
		return nil, Refusal(codes.InvalidArgument, identityv1.FailureReason_CSR_INVALID)
	}
	resp, err := i.Sign(id, csr.PublicKey)
	if err != nil {
		return nil, Refusal(codes.Internal, identityv1.FailureReason_SIGNING_FAILED)
	}
	if tamper != nil {
		tamper(resp)
	}
	return resp, nil
}

// Sign issues a Sandbox Certificate for id and key to the profile.
func (i *Issuer) Sign(id Identity, key any) (*identityv1.MintSandboxCertificateResponse, error) {
	sid, err := id.SPIFFEID(i.TrustDomain)
	if err != nil {
		return nil, err
	}
	ext, err := id.Extension()
	if err != nil {
		return nil, err
	}
	life := i.Lifetime
	if life <= 0 {
		life = time.Hour
	}
	now := time.Now()
	if i.Now != nil {
		now = i.Now()
	}
	nb, na := now.Add(-i.Backdate), now.Add(life)
	tmpl := &x509.Certificate{
		SerialNumber: serial(), SignatureAlgorithm: x509.ECDSAWithSHA256,
		NotBefore: nb, NotAfter: na, URIs: []*url.URL{sid.URL()},
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		SubjectKeyId:    []byte{1, 2, 3, 4},
		ExtraExtensions: []pkix.Extension{ext},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, i.CA.Cert, key, i.CA.Key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	if _, err := sandboxcert.Verify([]*x509.Certificate{leaf}, i.CA.Pool(), i.TrustDomain, now); err != nil {
		return nil, errors.New("issued certificate fails verification: " + err.Error())
	}
	return &identityv1.MintSandboxCertificateResponse{
		CertificateChain: [][]byte{der},
		Identity: &identityv1.SandboxIdentity{
			SpiffeId: sid.String(), Namespace: id.Namespace, SandboxName: id.SandboxName, SandboxUid: id.SandboxUID,
			PodUid: id.PodUID, ClaimName: id.ClaimName, ClaimUid: id.ClaimUID,
		},
		NotBefore:    timestamppb.New(leaf.NotBefore),
		NotAfter:     timestamppb.New(leaf.NotAfter),
		RefreshAfter: timestamppb.New(leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) * 9 / 10)),
	}, nil
}
