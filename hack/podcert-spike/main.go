// Command podcert-spike is the throwaway P0.5 PodCertificate signer. It issues
// certificates for signer boxe.dev/pod-identity with the SPIFFE ID
// spiffe://<trust-domain>/ns/<ns>/sa/<sa> from an in-memory CA, and publishes the
// CA as a ClusterTrustBundle. Refresh is scheduled shortly after issue so that
// rotation can be observed.
package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net/url"
	"path"
	"time"

	certsv1 "k8s.io/api/certificates/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

const signerName = "boxe.dev/pod-identity"

func main() {
	trustDomain := flag.String("trust-domain", "boxe.local", "SPIFFE trust domain")
	refreshAfter := flag.Duration("refresh-after", 11*time.Minute, "when kubelet should start refreshing (the API requires at least 10 minutes after notBefore)")
	flag.Parse()

	cfg, err := rest.InClusterConfig()
	if err != nil {
		log.Fatal(err)
	}
	cs := kubernetes.NewForConfigOrDie(cfg)
	ctx := context.Background()

	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "boxe pod-identity spike CA"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(30 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		log.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	publishTrustBundle(ctx, cs, caDER)
	log.Printf("signer %s ready, trust domain %s", signerName, *trustDomain)

	for {
		pcrs, err := cs.CertificatesV1().PodCertificateRequests(metav1.NamespaceAll).List(ctx, metav1.ListOptions{})
		if err != nil {
			log.Print(err)
			time.Sleep(2 * time.Second)
			continue
		}
		for i := range pcrs.Items {
			pcr := &pcrs.Items[i]
			if pcr.Spec.SignerName != signerName || len(pcr.Status.Conditions) > 0 {
				continue
			}
			if err := sign(ctx, cs, pcr, caCert, caKey, *trustDomain, *refreshAfter); err != nil {
				log.Printf("%s/%s: %v", pcr.Namespace, pcr.Name, err)
			}
		}
		time.Sleep(time.Second)
	}
}

func publishTrustBundle(ctx context.Context, cs kubernetes.Interface, caDER []byte) {
	ctb := &certsv1.ClusterTrustBundle{
		ObjectMeta: metav1.ObjectMeta{Name: "boxe.dev:pod-identity:primary"},
		Spec: certsv1.ClusterTrustBundleSpec{
			SignerName:  signerName,
			TrustBundle: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})),
		},
	}
	api := cs.CertificatesV1().ClusterTrustBundles()
	_ = api.Delete(ctx, ctb.Name, metav1.DeleteOptions{})
	if _, err := api.Create(ctx, ctb, metav1.CreateOptions{}); err != nil && !apierrors.IsAlreadyExists(err) {
		log.Fatalf("publishing ClusterTrustBundle: %v", err)
	}
}

func sign(ctx context.Context, cs kubernetes.Interface, pcr *certsv1.PodCertificateRequest,
	caCert *x509.Certificate, caKey crypto.Signer, trustDomain string, refreshAfter time.Duration) error {
	// The kubelet sends a stub PKCS#10 request; its self-signature is the proof
	// that the kubelet holds the private key. Only the public key is used.
	csr, err := x509.ParseCertificateRequest(pcr.Spec.StubPKCS10Request)
	if err != nil {
		return fmt.Errorf("stub PKCS#10 request: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return fmt.Errorf("proof of possession: %w", err)
	}
	pub := csr.PublicKey
	lifetime := time.Duration(*pcr.Spec.MaxExpirationSeconds) * time.Second
	if lifetime > 24*time.Hour {
		lifetime = 24 * time.Hour
	}
	notBefore := time.Now().Add(-time.Minute)
	notAfter := notBefore.Add(lifetime)
	refresh := time.Now().Add(refreshAfter)
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	id := &url.URL{Scheme: "spiffe", Host: trustDomain, Path: path.Join("/ns", pcr.Namespace, "sa", pcr.Spec.ServiceAccountName)}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: rand.Text()},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		URIs:         []*url.URL{id},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, pub, caKey)
	if err != nil {
		return err
	}
	pcr.Status.CertificateChain = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	pcr.Status.NotBefore = &metav1.Time{Time: notBefore}
	pcr.Status.BeginRefreshAt = &metav1.Time{Time: refresh}
	pcr.Status.NotAfter = &metav1.Time{Time: notAfter}
	pcr.Status.Conditions = []metav1.Condition{{
		Type:               certsv1.PodCertificateRequestConditionTypeIssued,
		Status:             metav1.ConditionTrue,
		Reason:             "Issued",
		Message:            "issued by the boxe spike signer",
		LastTransitionTime: metav1.Now(),
	}}
	if _, err := cs.CertificatesV1().PodCertificateRequests(pcr.Namespace).UpdateStatus(ctx, pcr, metav1.UpdateOptions{}); err != nil {
		return err
	}
	log.Printf("issued %s for pod %s/%s (uid %s), valid until %s, refresh at %s",
		id, pcr.Namespace, pcr.Spec.PodName, pcr.Spec.PodUID, notAfter.Format(time.RFC3339), refresh.Format(time.RFC3339))
	return nil
}
