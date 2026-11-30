package tunnel

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	identityv1 "github.com/samueltorres/boxe/api/proto/boxe/identity/v1"
	"github.com/samueltorres/boxe/internal/nodeagent"
	"github.com/samueltorres/boxe/internal/sandboxcert"
)

// Issuer is the identity service client (identityv1.IdentityServiceClient).
type Issuer interface {
	MintSandboxCertificate(ctx context.Context, in *identityv1.MintSandboxCertificateRequest, opts ...grpc.CallOption) (*identityv1.MintSandboxCertificateResponse, error)
}

// credential is one Sandbox Certificate with its key, bound to the one
// registration (pod UID) it was requested for. It lives only in memory.
type credential struct {
	cert         tls.Certificate
	leaf         *x509.Certificate
	identity     sandboxcert.Identity
	spiffeID     string
	serial       string
	notBefore    time.Time
	notAfter     time.Time
	refreshAfter time.Time
}

func (c *credential) valid(now time.Time) bool {
	return c != nil && !now.Before(c.notBefore) && now.Before(c.notAfter)
}

// mint generates a new ECDSA P-256 key, asks the identity service for a
// certificate for the registration's pod, and checks the answer as
// docs/dev/contracts/identity-service.md requires before returning it.
func (t *Tunnel) mint(ctx context.Context, reg nodeagent.Registration, want sandboxcert.Identity) (*credential, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, t.cfg.MintTimeout)
	defer cancel()
	resp, err := t.cfg.Issuer.MintSandboxCertificate(cctx, &identityv1.MintSandboxCertificateRequest{
		PodNamespace:              reg.Binding.Namespace,
		PodName:                   reg.Binding.PodName,
		PodUid:                    string(reg.Binding.PodUID),
		CertificateSigningRequest: csr,
	})
	if err != nil {
		return nil, err
	}
	cred, err := t.check(resp, key, reg, want)
	if err != nil {
		return nil, &mismatchError{err}
	}
	return cred, nil
}

// mismatchError: the identity service answered, but the certificate is not
// one this registration may use. The client discards it and asks again.
type mismatchError struct{ err error }

func (e *mismatchError) Error() string { return "certificate refused by boxe-node: " + e.err.Error() }
func (e *mismatchError) Unwrap() error { return e.err }

// check applies the client's checks: the leaf carries the key generated for
// this request; the chain and the leaf pass the Sandbox Certificate verifier
// rules against the Sandbox trust bundle; the response's identity equals the
// leaf's SPIFFE ID and extension; and that identity equals this
// registration's binding.
func (t *Tunnel) check(resp *identityv1.MintSandboxCertificateResponse, key *ecdsa.PrivateKey, reg nodeagent.Registration, want sandboxcert.Identity) (*credential, error) {
	if len(resp.GetCertificateChain()) == 0 {
		return nil, errors.New("empty certificate chain")
	}
	chain := make([]*x509.Certificate, 0, len(resp.CertificateChain))
	for _, der := range resp.CertificateChain {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("parsing certificate: %w", err)
		}
		chain = append(chain, c)
	}
	leaf := chain[0]
	if !key.PublicKey.Equal(leaf.PublicKey) {
		return nil, errors.New("leaf does not carry the key generated for this request")
	}
	var roots *x509.CertPool
	if t.cfg.SandboxRoots != nil {
		roots = t.cfg.SandboxRoots()
	}
	v, err := sandboxcert.Verify(chain, roots, t.cfg.TrustDomain, t.now())
	if err != nil {
		return nil, err
	}
	id := resp.GetIdentity()
	got := sandboxcert.Identity{
		Version: sandboxcert.Version, Namespace: id.GetNamespace(), SandboxName: id.GetSandboxName(),
		SandboxUID: id.GetSandboxUid(), PodUID: id.GetPodUid(), ClaimName: id.GetClaimName(), ClaimUID: id.GetClaimUid(),
	}
	if got != v.Identity || id.GetSpiffeId() != v.SPIFFEID.String() {
		return nil, errors.New("response identity differs from the certificate's")
	}
	if v.Identity != want || v.SPIFFEID.String() != reg.Binding.SPIFFEID {
		return nil, fmt.Errorf("certificate names %s (pod %s), not this registration's %s (pod %s)",
			v.SPIFFEID, v.Identity.PodUID, reg.Binding.SPIFFEID, want.PodUID)
	}
	nb, na := resp.GetNotBefore().AsTime(), resp.GetNotAfter().AsTime()
	if !nb.Equal(leaf.NotBefore) || !na.Equal(leaf.NotAfter) {
		return nil, errors.New("response validity differs from the certificate's")
	}
	refresh := resp.GetRefreshAfter().AsTime()
	if resp.GetRefreshAfter() == nil || refresh.Before(nb) || refresh.After(na) {
		refresh = nb.Add(na.Sub(nb) * 9 / 10)
	}
	return &credential{
		cert:     tls.Certificate{Certificate: resp.CertificateChain, PrivateKey: key, Leaf: leaf},
		leaf:     leaf,
		identity: v.Identity, spiffeID: v.SPIFFEID.String(), serial: leaf.SerialNumber.Text(16),
		notBefore: nb, notAfter: na, refreshAfter: refresh,
	}, nil
}

// outcome is what the client does after a refused request
// (docs/dev/contracts/identity-service.md, Errors).
type outcome int

const (
	// retryBackoff: transient; retry with backoff.
	retryBackoff outcome = iota
	// final: no certificate for this pod UID, ever.
	final
	// waitChange: ask again after the next change to the pod or Sandbox.
	waitChange
	// clientBug: do not repeat the request; wait for the next change.
	clientBug
)

func (o outcome) String() string {
	return [...]string{"retry", "final", "wait for change", "client bug"}[o]
}

// classify maps an Issuer error to the client action. A status without a
// boxe ErrorInfo, or with a reason it does not know, is treated as its code
// alone implies.
func classify(err error) (outcome, codes.Code, string) {
	var mm *mismatchError
	if errors.As(err, &mm) {
		return retryBackoff, codes.OK, "CERTIFICATE_MISMATCH"
	}
	st, _ := status.FromError(err)
	reason := ""
	for _, d := range st.Details() {
		if ei, ok := d.(*errdetails.ErrorInfo); ok && ei.GetDomain() == "identity.boxe.dev" {
			reason = ei.GetReason()
		}
	}
	switch st.Code() {
	case codes.InvalidArgument:
		return clientBug, st.Code(), reason
	case codes.NotFound, codes.Aborted:
		return final, st.Code(), reason
	case codes.PermissionDenied:
		// RUNTIME_CLASS_NOT_ALLOWED (P5.10): runtimeClassName cannot change;
		// SANDBOX_IN_SYSTEM_NAMESPACE (Q212): nor can a namespace.
		switch reason {
		case identityv1.FailureReason_POD_NOT_ON_CALLER_NODE.String(), identityv1.FailureReason_RUNTIME_CLASS_NOT_ALLOWED.String(),
			identityv1.FailureReason_SANDBOX_IN_SYSTEM_NAMESPACE.String():
			return final, st.Code(), reason
		}
		return retryBackoff, st.Code(), reason
	case codes.FailedPrecondition:
		return waitChange, st.Code(), reason
	default:
		return retryBackoff, st.Code(), reason
	}
}
