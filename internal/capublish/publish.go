// Package capublish publishes boxe's CA roots as ClusterTrustBundles, and the
// Guest trust bundle made from the public roots and the interception root.
//
// cert-manager issues each CA's root (self-signed, ten years, renewed with
// the same key) and, from it, an intermediate that the signer holds and
// that cert-manager renews with a new key. Verifiers trust only the root, so
// a renewed intermediate needs no new trust. The root a bundle holds is the
// ca.crt of the CA's intermediate Secret: the publisher reads that Secret,
// never the root's, so the only key it can read is the intermediate's,
// which the signer holds anyway.
//
// A bundle holds the current root only. A renewed root has the same key and
// subject as the one it replaces, so every chain verifies against either and
// nothing needs the previous certificate; after a re-key (the response to a
// compromised root) the previous root must stop being trusted at once.
//
// Fail closed: a CA whose Secret is missing or whose root is not a
// self-signed CA valid now (for the ingress serving CA, with exactly the
// ingress domain's name constraints), or does not sign its intermediate, is
// not published: its bundle stays as it was and the run fails.
package capublish

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"time"

	certsv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/client-go/kubernetes"

	"github.com/boxeai/boxe/internal/localca"
)

// Known is each CA boxe publishes, by name.
var Known = map[string]struct {
	TrustBundle, Signer, BundleLabel string
	// Constrained: the root must be name-constrained to the ingress domain.
	Constrained bool
	// Guest: the Guest trust bundle carries this CA's root.
	Guest bool
}{
	"component-identity": {TrustBundle: "boxe.dev:component-identity:primary", Signer: "boxe.dev/component-identity", BundleLabel: "component-identity"},
	"sandbox-identity":   {TrustBundle: "boxe.dev:sandbox-identity:primary", Signer: "boxe.dev/sandbox-identity", BundleLabel: "sandbox-identity"},
	"ingress-serving":    {TrustBundle: "boxe.dev:ingress-serving:primary", Signer: "boxe.dev/ingress-serving", BundleLabel: "ingress-serving", Constrained: true},
	"egress-mitm":        {TrustBundle: "boxe.dev:egress-mitm:primary", Signer: "boxe.dev/egress-mitm", BundleLabel: "egress-mitm", Guest: true},
}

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

// Config is the publisher's configuration file (JSON).
type Config struct {
	// Namespace holds every intermediate Secret.
	Namespace string     `json:"namespace"`
	CAs       []CAConfig `json:"cas"`
}

// CAConfig is one CA in Config.
type CAConfig struct {
	Name string `json:"name"`
	// Secret is the CA intermediate's kubernetes.io/tls Secret; its ca.crt
	// is the root.
	Secret string `json:"secret"`
	// IngressDomain is required for ingress-serving: its root must be
	// name-constrained to it.
	IngressDomain string `json:"ingressDomain,omitempty"`
}

// LoadConfig reads and checks a Config file.
func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

// Validate checks the configuration before any I/O.
func (c *Config) Validate() error {
	if c.Namespace == "" {
		return errors.New("namespace is required")
	}
	seen := map[string]bool{}
	for _, ca := range c.CAs {
		k, ok := Known[ca.Name]
		switch {
		case !ok:
			return fmt.Errorf("unknown CA %q", ca.Name)
		case seen[ca.Name]:
			return fmt.Errorf("CA %q listed twice", ca.Name)
		case ca.Secret == "":
			return fmt.Errorf("CA %q: secret is required", ca.Name)
		case k.Constrained && ca.IngressDomain == "":
			return fmt.Errorf("CA %q: ingressDomain is required", ca.Name)
		case !k.Constrained && ca.IngressDomain != "":
			return fmt.Errorf("CA %q: ingressDomain applies to ingress-serving only", ca.Name)
		}
		seen[ca.Name] = true
	}
	return nil
}

// Publish publishes every CA of cfg (or only the one named only), and the
// Guest trust bundle with the egress-mitm CA. A CA that fails is left as it
// was and the others still run; the error names every failure.
func Publish(ctx context.Context, cs kubernetes.Interface, cfg *Config, only string, now time.Time, log *slog.Logger) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	var errs []error
	ran := 0
	for _, ca := range cfg.CAs {
		if only != "" && ca.Name != only {
			continue
		}
		ran++
		k := Known[ca.Name]
		root, err := publishCA(ctx, cs, cfg.Namespace, ca, now, log)
		if err != nil {
			log.Error("CA root not published; its trust bundle is left as it was", "ca", ca.Name, "err", err)
			errs = append(errs, fmt.Errorf("%s: %w", ca.Name, err))
		}
		if !k.Guest {
			continue
		}
		if root == nil {
			// The Guest bundle still follows the public roots, with the
			// interception root as last published.
			got, gerr := cs.CertificatesV1().ClusterTrustBundles().Get(ctx, k.TrustBundle, metav1.GetOptions{})
			if gerr != nil {
				errs = append(errs, fmt.Errorf("Guest trust bundle not published: reading %s: %w", k.TrustBundle, gerr))
				continue
			}
			root = []byte(got.Spec.TrustBundle)
		}
		if err := ensureGuest(ctx, cs, root, log); err != nil {
			errs = append(errs, err)
		}
	}
	if only != "" && ran == 0 {
		return fmt.Errorf("CA %q is not configured", only)
	}
	return errors.Join(errs...)
}

// publishCA reads the CA's intermediate Secret, checks its root and
// publishes it. It returns the root as PEM.
func publishCA(ctx context.Context, cs kubernetes.Interface, namespace string, ca CAConfig, now time.Time, log *slog.Logger) ([]byte, error) {
	k := Known[ca.Name]
	s, err := cs.CoreV1().Secrets(namespace).Get(ctx, ca.Secret, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, fmt.Errorf("no Secret %s/%s yet: waiting for cert-manager to issue the intermediate", namespace, ca.Secret)
	} else if err != nil {
		return nil, fmt.Errorf("reading Secret %s/%s: %w", namespace, ca.Secret, err)
	}
	_, root, err := localca.ParseChain(s.Data[corev1.TLSCertKey], s.Data[corev1.ServiceAccountRootCAKey], now)
	if err != nil {
		return nil, fmt.Errorf("Secret %s/%s: %w", namespace, ca.Secret, err)
	}
	constrainTo := ""
	if k.Constrained {
		constrainTo = ca.IngressDomain
	}
	if err := localca.CheckRoot(root, constrainTo, now); err != nil {
		return nil, fmt.Errorf("Secret %s/%s: %w", namespace, ca.Secret, err)
	}
	pemRoot := localca.RootPEM(root)
	labels := map[string]string{"app.kubernetes.io/part-of": "boxe", "boxe.dev/trust-bundle": k.BundleLabel}
	changed, err := EnsureBundlePEM(ctx, cs, k.TrustBundle, k.Signer, labels, string(pemRoot), log)
	if err != nil {
		return nil, fmt.Errorf("publishing ClusterTrustBundle %s: %w", k.TrustBundle, err)
	}
	if changed {
		log.Info("CA root published", "ca", ca.Name, "bundle", k.TrustBundle, "subject", root.Subject.String(),
			"serial", root.SerialNumber.Text(16), "notAfter", root.NotAfter.UTC().Format(time.RFC3339))
	}
	return pemRoot, nil
}

// ensureGuest publishes the Guest bundle as every certificate of every
// public-roots ClusterTrustBundle plus mitmRoots, de-duplicated. When the
// public roots cannot be read, or hold no certificate, it never publishes a
// bundle without them: an existing Guest bundle keeps its certificates and
// gains mitmRoots, none is created, and the error says so.
func ensureGuest(ctx context.Context, cs kubernetes.Interface, mitmRoots []byte, log *slog.Logger) error {
	public, perr := publicRoots(ctx, cs)
	if perr == nil && len(public) == 0 {
		perr = errors.New("no certificate in any ClusterTrustBundle of signer " + PublicRootsSigner)
	}
	base := public
	var kept error
	if perr != nil {
		got, gerr := cs.CertificatesV1().ClusterTrustBundles().Get(ctx, GuestTrustBundle, metav1.GetOptions{})
		switch {
		case apierrors.IsNotFound(gerr):
			return fmt.Errorf("Guest trust bundle not created: the public roots are unusable: %w", perr)
		case gerr != nil:
			return fmt.Errorf("reading the Guest trust bundle: %w", gerr)
		}
		base = certificates(got.Spec.TrustBundle)
		kept = fmt.Errorf("Guest trust bundle kept from its last public roots: %w", perr)
		log.Error("public roots unusable; the Guest trust bundle keeps its certificates and gains the interception root", "err", perr)
	}
	roots := joinPEM(append(base, certificates(string(mitmRoots))...))
	if _, err := EnsureBundlePEM(ctx, cs, GuestTrustBundle, GuestSigner, guestLabels, roots, log); err != nil {
		return fmt.Errorf("publishing ClusterTrustBundle %s: %w", GuestTrustBundle, err)
	}
	return kept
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
	slices.SortFunc(l.Items, func(a, b certsv1.ClusterTrustBundle) int { return strings.Compare(a.Name, b.Name) })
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

// EnsureBundlePEM creates or updates the ClusterTrustBundle name for
// signerName so that it holds exactly roots (concatenated PEM) and labels.
// It reports whether it wrote. The caller needs get, create and update on
// clustertrustbundles and attest on the signer name.
func EnsureBundlePEM(ctx context.Context, cs kubernetes.Interface, name, signerName string, labels map[string]string, roots string, log *slog.Logger) (bool, error) {
	if log == nil {
		log = slog.Default()
	}
	want := &certsv1.ClusterTrustBundle{
		ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels},
		Spec:       certsv1.ClusterTrustBundleSpec{SignerName: signerName, TrustBundle: roots},
	}
	n := strings.Count(roots, "-----BEGIN CERTIFICATE-----")
	api := cs.CertificatesV1().ClusterTrustBundles()
	got, err := api.Get(ctx, want.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		if _, err := api.Create(ctx, want, metav1.CreateOptions{}); err != nil {
			return false, err
		}
		log.Info("ClusterTrustBundle created", "name", want.Name, "roots", n)
		return true, nil
	} else if err != nil {
		return false, err
	}
	if apiequality.Semantic.DeepEqual(got.Spec, want.Spec) && apiequality.Semantic.DeepEqual(got.Labels, want.Labels) {
		return false, nil
	}
	got = got.DeepCopy()
	got.Labels = want.Labels
	got.Spec = want.Spec
	if _, err := api.Update(ctx, got, metav1.UpdateOptions{}); err != nil {
		return false, err
	}
	log.Info("ClusterTrustBundle updated", "name", want.Name, "roots", n)
	return true, nil
}
