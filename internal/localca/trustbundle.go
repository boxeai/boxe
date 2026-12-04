package localca

import (
	"context"
	"log/slog"
	"strings"

	certsv1 "k8s.io/api/certificates/v1"
	apiequality "k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// EnsureClusterTrustBundle creates or updates the ClusterTrustBundle name for
// signerName so that it holds every root in pool, with the given labels. The
// caller needs get, create and update on clustertrustbundles and attest on the
// signer name.
func EnsureClusterTrustBundle(ctx context.Context, cs kubernetes.Interface, name, signerName string, labels map[string]string, pool *Pool) error {
	return EnsureBundlePEM(ctx, cs, name, signerName, labels, pool.TrustBundlePEM())
}

// EnsureBundlePEM is EnsureClusterTrustBundle with the roots given as
// concatenated PEM.
func EnsureBundlePEM(ctx context.Context, cs kubernetes.Interface, name, signerName string, labels map[string]string, roots string) error {
	want := &certsv1.ClusterTrustBundle{
		ObjectMeta: metav1.ObjectMeta{Name: name, Labels: labels},
		Spec:       certsv1.ClusterTrustBundleSpec{SignerName: signerName, TrustBundle: roots},
	}
	n := strings.Count(roots, "-----BEGIN CERTIFICATE-----")
	api := cs.CertificatesV1().ClusterTrustBundles()
	got, err := api.Get(ctx, want.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		if _, err := api.Create(ctx, want, metav1.CreateOptions{}); err != nil {
			return err
		}
		slog.Info("ClusterTrustBundle created", "name", want.Name, "roots", n)
		return nil
	} else if err != nil {
		return err
	}
	if apiequality.Semantic.DeepEqual(got.Spec, want.Spec) && apiequality.Semantic.DeepEqual(got.Labels, want.Labels) {
		return nil
	}
	got = got.DeepCopy()
	got.Labels = want.Labels
	got.Spec = want.Spec
	if _, err := api.Update(ctx, got, metav1.UpdateOptions{}); err != nil {
		return err
	}
	slog.Info("ClusterTrustBundle updated", "name", want.Name, "roots", n)
	return nil
}
