package podcert

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"testing"
	"time"

	certsv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/utils/ptr"

	"github.com/boxeai/boxe/internal/boxex509"
	"github.com/boxeai/boxe/internal/localca"
)

func testCA(t *testing.T, validity time.Duration) *localca.CA {
	t.Helper()
	ca, err := localca.GenerateCA("test", localca.KeyTypeECDSAP256, validity)
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func testPCR(t *testing.T, maxSeconds int32) (*certsv1.PodCertificateRequest, *ecdsa.PrivateKey) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	return &certsv1.PodCertificateRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "req-1", Namespace: "boxe-system"},
		Spec: certsv1.PodCertificateRequestSpec{
			SignerName:           SignerName,
			PodName:              "boxe-node-abc",
			PodUID:               "pod-uid",
			ServiceAccountName:   "boxe-node",
			ServiceAccountUID:    "sa-uid",
			NodeName:             "node-1",
			NodeUID:              "node-uid",
			MaxExpirationSeconds: ptr.To(maxSeconds),
			StubPKCS10Request:    csr,
		},
	}, key
}

// parseChain returns the leaf of a PEM chain and a pool of the rest.
func parseChain(t *testing.T, s string) (*x509.Certificate, *x509.CertPool) {
	t.Helper()
	var chain []*x509.Certificate
	rest := []byte(s)
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		chain = append(chain, c)
	}
	if len(chain) == 0 {
		t.Fatal("no PEM in chain")
	}
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	return chain[0], inter
}

func TestIssue(t *testing.T) {
	pool := testCA(t, 365*24*time.Hour)
	now := time.Now().Add(time.Hour).Truncate(time.Second).Add(123)
	is := &Issuer{TrustDomain: "boxe.local", MaxLifetime: 24 * time.Hour, RefreshFraction: 0.5, Now: func() time.Time { return now }}

	pcr, key := testPCR(t, 48*3600)
	st, err := is.Issue(pcr, pool)
	if err != nil {
		t.Fatal(err)
	}
	leaf, inter := parseChain(t, st.CertificateChain)
	if got := leaf.URIs[0].String(); got != "spiffe://boxe.local/ns/boxe-system/sa/boxe-node" || len(leaf.URIs) != 1 {
		t.Fatalf("URIs = %v", leaf.URIs)
	}
	if !leaf.PublicKey.(*ecdsa.PublicKey).Equal(&key.PublicKey) {
		t.Fatal("leaf key is not the requester's key")
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool.Roots(), Intermediates: inter, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("verify against the root with the served intermediate: %v", err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool.Roots(), CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err == nil {
		t.Fatal("the leaf verified without its intermediate: it is not signed by the intermediate")
	}
	if !leaf.NotBefore.Equal(st.NotBefore.Time) || !leaf.NotAfter.Equal(st.NotAfter.Time) {
		t.Fatalf("status times %v..%v differ from leaf %v..%v", st.NotBefore, st.NotAfter, leaf.NotBefore, leaf.NotAfter)
	}
	if got := leaf.NotAfter.Sub(leaf.NotBefore); got != 24*time.Hour {
		t.Fatalf("lifetime %s not capped to 24h", got)
	}
	if got := st.BeginRefreshAt.Sub(st.NotBefore.Time); got != 12*time.Hour {
		t.Fatalf("refresh %s after notBefore, want 12h", got)
	}
	if leaf.IsCA || len(leaf.DNSNames) != 0 || len(leaf.IPAddresses) != 0 || len(leaf.EmailAddresses) != 0 {
		t.Fatal("leaf is a CA or has other SANs")
	}
	if !leaf.BasicConstraintsValid || leaf.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Fatalf("basic constraints %v, key usage %v", leaf.BasicConstraintsValid, leaf.KeyUsage)
	}
	for _, e := range leaf.Extensions {
		if (e.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 15}) || e.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 19})) && !e.Critical {
			t.Fatalf("extension %v not critical", e.Id)
		}
		if e.Id.Equal(boxex509.OIDComponentPodIdentity) && e.Critical {
			t.Fatal("pod identity extension is critical")
		}
	}
	podID, err := boxex509.ComponentPodIdentityFromCertificate(leaf)
	if err != nil {
		t.Fatal(err)
	}
	want := boxex509.ComponentPodIdentity{Version: 1, Namespace: "boxe-system", ServiceAccountName: "boxe-node", ServiceAccountUID: "sa-uid",
		PodName: "boxe-node-abc", PodUID: "pod-uid", NodeName: "node-1", NodeUID: "node-uid"}
	if *podID != want {
		t.Fatalf("pod identity %+v, want %+v", *podID, want)
	}
}

func TestIssueKeyTypes(t *testing.T) {
	is := &Issuer{TrustDomain: "boxe.local", MaxLifetime: 24 * time.Hour}
	pool := testCA(t, 365*24*time.Hour)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	for name, c := range map[string]struct {
		key crypto.Signer
		ok  bool
	}{"P-384": {p384, false}, "RSA": {rsaKey, false}, "Ed25519": {edKey, true}} {
		pcr, _ := testPCR(t, 3600)
		csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, c.key)
		if err != nil {
			t.Fatal(err)
		}
		pcr.Spec.StubPKCS10Request = csr
		_, err = is.Issue(pcr, pool)
		var reqErr *RequestError
		switch {
		case c.ok && err != nil:
			t.Errorf("%s: %v", name, err)
		case !c.ok && !(errors.As(err, &reqErr) && reqErr.Type == certsv1.PodCertificateRequestConditionTypeDenied &&
			reqErr.Reason == certsv1.PodCertificateRequestConditionUnsupportedKeyType):
			t.Errorf("%s: err = %v, want Denied/UnsupportedKeyType", name, err)
		}
	}
}

func testPodNode(pcr *certsv1.PodCertificateRequest) (*corev1.Pod, *corev1.Node) {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: pcr.Spec.PodName, Namespace: pcr.Namespace, UID: pcr.Spec.PodUID},
		Spec:       corev1.PodSpec{NodeName: string(pcr.Spec.NodeName), ServiceAccountName: pcr.Spec.ServiceAccountName},
	}, &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: string(pcr.Spec.NodeName), UID: pcr.Spec.NodeUID},
	}
}

func TestCheckPod(t *testing.T) {
	pcr, _ := testPCR(t, 3600)
	pod, node := testPodNode(pcr)
	if err := CheckPod(pcr, pod, node); err != nil {
		t.Fatalf("matching pod refused: %v", err)
	}
	sandboxRef := func(controller bool, apiVersion string) metav1.OwnerReference {
		return metav1.OwnerReference{APIVersion: apiVersion, Kind: "Sandbox", Name: pod.Name, UID: "sb-uid", Controller: ptr.To(controller)}
	}
	for name, c := range map[string]struct {
		mutate func(p *corev1.Pod, n *corev1.Node) (*corev1.Pod, *corev1.Node)
		reason string
	}{
		"sandbox controller": {func(p *corev1.Pod, n *corev1.Node) (*corev1.Pod, *corev1.Node) {
			p.OwnerReferences = []metav1.OwnerReference{sandboxRef(true, "agents.x-k8s.io/v1beta1")}
			return p, n
		}, "SandboxPod"},
		"sandbox non-controller": {func(p *corev1.Pod, n *corev1.Node) (*corev1.Pod, *corev1.Node) {
			p.OwnerReferences = []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "rs", Controller: ptr.To(true)}, sandboxRef(false, "agents.x-k8s.io/v1alpha1")}
			return p, n
		}, "SandboxPod"},
		"pod missing": {func(p *corev1.Pod, n *corev1.Node) (*corev1.Pod, *corev1.Node) { return nil, n }, "PodNotFound"},
		"pod uid":     {func(p *corev1.Pod, n *corev1.Node) (*corev1.Pod, *corev1.Node) { p.UID = "other"; return p, n }, "PodMismatch"},
		"pod node": {func(p *corev1.Pod, n *corev1.Node) (*corev1.Pod, *corev1.Node) {
			p.Spec.NodeName = "node-2"
			return p, n
		}, "PodMismatch"},
		"pod sa": {func(p *corev1.Pod, n *corev1.Node) (*corev1.Pod, *corev1.Node) {
			p.Spec.ServiceAccountName = ""
			return p, n
		}, "PodMismatch"},
		"node missing": {func(p *corev1.Pod, n *corev1.Node) (*corev1.Pod, *corev1.Node) { return p, nil }, "NodeNotFound"},
		"node uid":     {func(p *corev1.Pod, n *corev1.Node) (*corev1.Pod, *corev1.Node) { n.UID = "other"; return p, n }, "NodeMismatch"},
	} {
		p, n := c.mutate(pod.DeepCopy(), node.DeepCopy())
		err := CheckPod(pcr, p, n)
		var reqErr *RequestError
		if !errors.As(err, &reqErr) || reqErr.Reason != c.reason || reqErr.Type != certsv1.PodCertificateRequestConditionTypeDenied {
			t.Errorf("%s: err = %v, want Denied/%s", name, err, c.reason)
		}
	}
	// A Kind named Sandbox in another group is not agent-sandbox's.
	p := pod.DeepCopy()
	p.OwnerReferences = []metav1.OwnerReference{sandboxRef(true, "example.com/v1")}
	if err := CheckPod(pcr, p, node); err != nil {
		t.Errorf("foreign Sandbox kind refused: %v", err)
	}
}

func TestIssueRefreshClamp(t *testing.T) {
	pool := testCA(t, 365*24*time.Hour)
	is := &Issuer{TrustDomain: "boxe.local", MaxLifetime: 24 * time.Hour, RefreshFraction: 0}
	pcr, _ := testPCR(t, 3600)
	st, err := is.Issue(pcr, pool)
	if err != nil {
		t.Fatal(err)
	}
	if got := st.BeginRefreshAt.Sub(st.NotBefore.Time); got != MinRefreshDelay {
		t.Fatalf("refresh %s after notBefore, want %s", got, MinRefreshDelay)
	}
	if got := st.NotAfter.Sub(st.NotBefore.Time); got != time.Hour {
		t.Fatalf("lifetime %s, want requested 1h", got)
	}
}

func TestIssueRefusals(t *testing.T) {
	is := &Issuer{TrustDomain: "boxe.local", MaxLifetime: 24 * time.Hour}
	pool := testCA(t, 365*24*time.Hour)

	pcr, _ := testPCR(t, 3600)
	pcr.Spec.StubPKCS10Request[len(pcr.Spec.StubPKCS10Request)-1] ^= 0xff
	if _, err := is.Issue(pcr, pool); !isDenied(err) {
		t.Errorf("tampered CSR: err = %v, want Denied", err)
	}

	pcr, _ = testPCR(t, 3600)
	pcr.Spec.StubPKCS10Request = []byte("garbage")
	if _, err := is.Issue(pcr, pool); !isDenied(err) {
		t.Errorf("garbage CSR: err = %v, want Denied", err)
	}

	pcr, _ = testPCR(t, 3600)
	if _, err := is.Issue(pcr, nil); !errors.Is(err, localca.ErrNoCA) {
		t.Errorf("no CA: err = %v", err)
	}

	pcr, _ = testPCR(t, 3600)
	pcr.Spec.SignerName = "example.com/other"
	if _, err := is.Issue(pcr, pool); err == nil {
		t.Error("other signer issued")
	}

	// A CA that expires within the minimum lifetime cannot issue.
	pcr, _ = testPCR(t, 3600)
	var reqErr *RequestError
	if _, err := is.Issue(pcr, testCA(t, 30*time.Minute)); !errors.As(err, &reqErr) || reqErr.Type != certsv1.PodCertificateRequestConditionTypeFailed {
		t.Errorf("expiring CA: err = %v, want Failed", err)
	}

	// A leaf never outlives its intermediate: one that ends in 10h caps a
	// 24h request.
	short := testCA(t, 10*time.Hour)
	is.Now = time.Now
	pcr, _ = testPCR(t, 24*3600)
	st, err := is.Issue(pcr, short)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := parseChain(t, st.CertificateChain)
	if leaf.NotAfter.After(short.Certificate.NotAfter) || !st.NotAfter.Time.Equal(leaf.NotAfter) {
		t.Fatalf("leaf ends %s, after its intermediate %s", leaf.NotAfter, short.Certificate.NotAfter)
	}
}

func isDenied(err error) bool {
	var reqErr *RequestError
	return errors.As(err, &reqErr) && reqErr.Type == certsv1.PodCertificateRequestConditionTypeDenied
}

func TestIssuerValidate(t *testing.T) {
	for _, is := range []Issuer{
		{TrustDomain: "", MaxLifetime: time.Hour},
		{TrustDomain: "boxe.local", MaxLifetime: 59 * time.Minute},
		{TrustDomain: "boxe.local", MaxLifetime: time.Hour, RefreshFraction: 1},
		{TrustDomain: "boxe.local", MaxLifetime: 25 * time.Hour},
	} {
		if err := is.Validate(); err == nil {
			t.Errorf("%+v validated", is)
		}
	}
}

type staticPools struct{ p *localca.CA }

func (s staticPools) Current() *localca.CA     { return s.p }
func (s staticPools) Changed() <-chan struct{} { return nil }

// The signer issues and denies; it publishes no trust bundle (boxe-ca
// publish does).
func TestControllerIssues(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	pool := testCA(t, 365*24*time.Hour)
	pcr, _ := testPCR(t, 3600)
	done := pcr.DeepCopy()
	done.Name = "already-issued"
	done.Status.Conditions = []metav1.Condition{{Type: certsv1.PodCertificateRequestConditionTypeFailed, Status: metav1.ConditionTrue, Reason: "X"}}
	pod, node := testPodNode(pcr)
	sandboxPCR, _ := testPCR(t, 3600)
	sandboxPCR.Name, sandboxPCR.Spec.PodName, sandboxPCR.Spec.PodUID = "req-sandbox", "coding-x", "sb-pod-uid"
	sandboxPod, _ := testPodNode(sandboxPCR)
	sandboxPod.OwnerReferences = []metav1.OwnerReference{{APIVersion: "agents.x-k8s.io/v1beta1", Kind: "Sandbox", Name: "coding-x", UID: "sb", Controller: ptr.To(true)}}
	cs := fake.NewClientset(pcr, done, pod, node, sandboxPCR, sandboxPod)

	c := NewController(cs, &Issuer{TrustDomain: "boxe.local", MaxLifetime: 24 * time.Hour}, staticPools{pool})
	go c.Run(ctx, 1)

	deadline := time.Now().Add(10 * time.Second)
	for {
		got, err := cs.CertificatesV1().PodCertificateRequests("boxe-system").Get(ctx, "req-1", metav1.GetOptions{})
		if err == nil && got.Status.CertificateChain != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("request not issued")
		}
		time.Sleep(20 * time.Millisecond)
	}
	for {
		got, _ := cs.CertificatesV1().PodCertificateRequests("boxe-system").Get(ctx, "req-sandbox", metav1.GetOptions{})
		if len(got.Status.Conditions) > 0 {
			c := got.Status.Conditions[0]
			if c.Type != certsv1.PodCertificateRequestConditionTypeDenied || c.Reason != "SandboxPod" || got.Status.CertificateChain != "" {
				t.Fatalf("Sandbox pod's request: %+v", got.Status)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Sandbox pod's request not denied")
		}
		time.Sleep(20 * time.Millisecond)
	}
	got, _ := cs.CertificatesV1().PodCertificateRequests("boxe-system").Get(ctx, "already-issued", metav1.GetOptions{})
	if got.Status.CertificateChain != "" {
		t.Fatal("finished request was re-signed")
	}
	if l, _ := cs.CertificatesV1().ClusterTrustBundles().List(ctx, metav1.ListOptions{}); len(l.Items) != 0 {
		t.Fatalf("the signer published %d trust bundles", len(l.Items))
	}
}
