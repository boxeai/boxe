package carotation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/client-go/kubernetes"

	"github.com/samueltorres/boxe/internal/localca"
)

// The Guest trust bundle: what every Sandbox's /etc/boxe/trust/ca-bundle.pem
// is, mounted straight from this ClusterTrustBundle.
const (
	GuestTrustBundle = "boxe.dev:guest-trust:primary"
	GuestSigner      = "boxe.dev/guest-trust"
	// PublicRootsSigner is the platform admins' signer for the public
	// roots Guests trust (hack/public-roots.sh); boxe only reads it.
	PublicRootsSigner = "boxe.dev/public-roots"
)

var guestLabels = map[string]string{"app.kubernetes.io/part-of": "boxe", "boxe.dev/trust-bundle": "guest-trust"}

// ensureGuest publishes the Guest bundle as every certificate of every
// public-roots ClusterTrustBundle plus mitmRoots, de-duplicated. When the
// public roots cannot be read, or hold no certificate, it never publishes a
// bundle without them: an existing Guest bundle keeps its certificates and
// gains mitmRoots, and none is created; the returned kept error says so. A
// failed write is err.
func ensureGuest(ctx context.Context, cs kubernetes.Interface, mitmRoots string, log *slog.Logger) (kept, err error) {
	public, perr := publicRoots(ctx, cs)
	if perr == nil && len(public) == 0 {
		perr = errors.New("no certificate in any ClusterTrustBundle of signer " + PublicRootsSigner)
	}
	base := public
	if perr != nil {
		got, gerr := cs.CertificatesV1().ClusterTrustBundles().Get(ctx, GuestTrustBundle, metav1.GetOptions{})
		switch {
		case apierrors.IsNotFound(gerr):
			return fmt.Errorf("Guest trust bundle not created: the public roots are unusable: %w", perr), nil
		case gerr != nil:
			return nil, fmt.Errorf("reading the Guest trust bundle: %w", gerr)
		}
		base = certificates(got.Spec.TrustBundle)
		kept = fmt.Errorf("Guest trust bundle kept from its last public roots: %w", perr)
		log.Error("public roots unusable; the Guest trust bundle keeps its certificates and gains the interception roots", "err", perr)
	}
	roots := joinPEM(append(base, certificates(mitmRoots)...))
	if err := localca.EnsureBundlePEM(ctx, cs, GuestTrustBundle, GuestSigner, guestLabels, roots); err != nil {
		return nil, fmt.Errorf("publishing ClusterTrustBundle %s: %w", GuestTrustBundle, err)
	}
	return kept, nil
}

// publicRoots is every certificate of every ClusterTrustBundle of the public
// roots' signer, in name order.
func publicRoots(ctx context.Context, cs kubernetes.Interface) ([][]byte, error) {
	l, err := cs.CertificatesV1().ClusterTrustBundles().List(ctx, metav1.ListOptions{
		FieldSelector: fields.OneTermEqualSelector("spec.signerName", PublicRootsSigner).String(),
	})
	if err != nil {
		return nil, fmt.Errorf("listing the public roots: %w", err)
	}
	var out [][]byte
	for _, b := range l.Items {
		if b.Spec.SignerName != PublicRootsSigner {
			continue // a client without the field selector
		}
		out = append(out, certificates(b.Spec.TrustBundle)...)
	}
	return out, nil
}

// certificates is the DER of every CERTIFICATE block of a PEM bundle.
func certificates(bundle string) [][]byte {
	var out [][]byte
	rest := []byte(bundle)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return out
		}
		if b.Type == "CERTIFICATE" {
			out = append(out, b.Bytes)
		}
	}
}

// joinPEM is ders as PEM, each certificate once, in first-seen order.
func joinPEM(ders [][]byte) string {
	seen := map[[32]byte]bool{}
	var buf bytes.Buffer
	for _, d := range ders {
		h := sha256.Sum256(d)
		if seen[h] {
			continue
		}
		seen[h] = true
		_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: d})
	}
	return buf.String()
}
