package carotation

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/samueltorres/boxe/internal/localca"
)

// Spec is one CA under rotation.
type Spec struct {
	// Name is the CA's name, the prefix of its CA IDs (component-identity,
	// sandbox-identity, token-issuer, ingress-serving, egress-mitm).
	Name string
	// SourceSecret is the kubernetes.io/tls Secret cert-manager writes.
	SourceSecret string
	// PoolSecret is the localca pool Secret the signers read.
	PoolSecret string
	// TrustBundle and Signer name the ClusterTrustBundle that publishes the
	// pool's roots; Labels are its labels.
	TrustBundle, Signer string
	Labels              map[string]string
	AgeIn, AgeOut       time.Duration
	// ConstrainTo, if set, is the DNS domain the root must be
	// name-constrained to.
	ConstrainTo string
	// Guest, if set, also publishes the Guest trust bundle: every
	// ClusterTrustBundle of the public roots' signer plus this CA's roots
	// (internal/carotation/guest.go).
	Guest bool
	// ReportStale, if set, is the signer of a ClusterTrustBundle whose
	// roots a pod's processes load at start (the interception roots in the
	// Guest bundle). Pods started before a new root was published get a
	// Warning Event when it is added and when it becomes active: what they
	// loaded does not hold it.
	ReportStale string
}

// Validate checks a Spec before any I/O.
func (s Spec) Validate() error {
	switch {
	case s.Name == "" || s.SourceSecret == "" || s.PoolSecret == "":
		return errors.New("name, source Secret and pool Secret are required")
	case s.SourceSecret == s.PoolSecret:
		return fmt.Errorf("%s: the source and pool Secrets must differ", s.Name)
	case s.TrustBundle == "" || s.Signer == "":
		return fmt.Errorf("%s: trust bundle and signer are required", s.Name)
	case s.AgeIn < 0 || s.AgeOut <= 0:
		return fmt.Errorf("%s: age-in must be at least 0 and age-out above 0", s.Name)
	}
	return nil
}

// Step runs one rotation step for spec in namespace: it reads the source
// and pool Secrets, applies Advance, writes the pool, and keeps the
// ClusterTrustBundle equal to the pool's roots. Any error leaves the pool
// as it was: a source that is missing or fails ParseSource never changes
// it, and a pool that cannot be parsed is never overwritten.
//
// The bundle is published with the roots of the old and new pools before
// the pool is written, so no signer ever signs with a root the bundle lacks.
func Step(ctx context.Context, cs kubernetes.Interface, namespace string, spec Spec, now time.Time, log *slog.Logger) error {
	if err := spec.Validate(); err != nil {
		return err
	}
	log = log.With("ca", spec.Name, "pool", namespace+"/"+spec.PoolSecret)
	secrets := cs.CoreV1().Secrets(namespace)

	poolSecret, err := secrets.Get(ctx, spec.PoolSecret, metav1.GetOptions{})
	var cur *localca.Pool
	switch {
	case apierrors.IsNotFound(err):
		poolSecret = nil
	case err != nil:
		return fmt.Errorf("reading pool Secret: %w", err)
	default:
		if cur, err = localca.Unmarshal(poolSecret.Data[localca.SecretKey]); err != nil {
			return fmt.Errorf("pool Secret is not a usable CA pool (left as it is): %w", err)
		}
	}

	source, err := secrets.Get(ctx, spec.SourceSecret, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		if cur == nil {
			return fmt.Errorf("no source Secret %s yet and no pool: waiting for cert-manager to issue the CA", spec.SourceSecret)
		}
		log.Warn("source Secret missing; the pool is kept as it is", "source", spec.SourceSecret)
		return ensureAll(ctx, cs, spec, cur.TrustBundlePEM(), log, nil)
	} else if err != nil {
		return fmt.Errorf("reading source Secret: %w", err)
	}
	src, err := ParseSource(source, spec.Name, spec.ConstrainTo, now)
	if err != nil {
		return fmt.Errorf("source Secret %s is not a usable CA (the pool is left as it is): %w", spec.SourceSecret, err)
	}

	next, changes := Advance(cur, src, spec.AgeIn, spec.AgeOut, now)
	if len(changes) == 0 {
		return ensureAll(ctx, cs, spec, cur.TrustBundlePEM(), log, nil)
	}
	union := next.TrustBundlePEM()
	if cur != nil {
		union = unionPEM(cur, next)
	}
	// soft collects a Guest bundle published from its last public roots:
	// the run fails, but the pool still advances.
	var soft error
	if err := ensureAll(ctx, cs, spec, union, log, &soft); err != nil {
		return err
	}
	data, err := localca.Marshal(next)
	if err != nil {
		return err
	}
	if poolSecret == nil {
		poolSecret = &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: spec.PoolSecret, Namespace: namespace,
				Labels: map[string]string{"app.kubernetes.io/part-of": "boxe", "boxe.dev/ca-pool": spec.PoolSecret}},
			Type: corev1.SecretTypeOpaque,
			Data: map[string][]byte{localca.SecretKey: data},
		}
		if _, err := secrets.Create(ctx, poolSecret, metav1.CreateOptions{}); err != nil {
			return fmt.Errorf("creating pool Secret: %w", err)
		}
	} else {
		poolSecret = poolSecret.DeepCopy()
		poolSecret.Data = map[string][]byte{localca.SecretKey: data}
		// The update carries the resourceVersion read above: a concurrent
		// run that changed the pool makes this one fail and retry later.
		if _, err := secrets.Update(ctx, poolSecret, metav1.UpdateOptions{}); err != nil {
			return fmt.Errorf("updating pool Secret: %w", err)
		}
	}
	for _, c := range changes {
		log.Info("CA pool rotated", "step", string(c.Action), "caID", c.CA, "activeFrom", formatTime(c.At), "active", next.ActiveForSigning)
	}
	if err := ensureAll(ctx, cs, spec, next.TrustBundlePEM(), log, &soft); err != nil {
		return err
	}
	if spec.ReportStale != "" {
		reportStale(ctx, cs, spec, next, changes, now, log)
	}
	return soft
}

// ensureAll publishes the CA's bundle with pemRoots and then, for a CA
// with Guest, the Guest bundle with the same roots. A Guest bundle kept
// from its last public roots is recorded in soft (returned at once when
// soft is nil); any write that fails is returned.
func ensureAll(ctx context.Context, cs kubernetes.Interface, spec Spec, pemRoots string, log *slog.Logger, soft *error) error {
	if err := ensureBundle(ctx, cs, spec, pemRoots, log); err != nil {
		return err
	}
	if !spec.Guest {
		return nil
	}
	kept, err := ensureGuest(ctx, cs, pemRoots, log)
	if err != nil {
		return err
	}
	if kept != nil {
		if soft == nil {
			return kept
		}
		*soft = kept
	}
	return nil
}

func ensureBundle(ctx context.Context, cs kubernetes.Interface, spec Spec, pemRoots string, log *slog.Logger) error {
	if err := localca.EnsureBundlePEM(ctx, cs, spec.TrustBundle, spec.Signer, spec.Labels, pemRoots); err != nil {
		return fmt.Errorf("publishing ClusterTrustBundle %s: %w", spec.TrustBundle, err)
	}
	return nil
}

// unionPEM is every root of a and every root of b not in a.
func unionPEM(a, b *localca.Pool) string {
	u := &localca.Pool{CAs: append([]*localca.CA(nil), a.CAs...)}
	for _, ca := range b.CAs {
		if find(a, ca.ID) == nil {
			u.CAs = append(u.CAs, ca)
		}
	}
	return u.TrustBundlePEM()
}

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
