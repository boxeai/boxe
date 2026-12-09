package egress

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/url"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/policy"
	"github.com/boxeai/boxe/internal/sandboxcert"
)

const td = "boxe.local"

var now = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)

// fakeCluster is a Cluster backed by maps.
type fakeCluster struct {
	err       error
	sandboxes map[string]*metav1.ObjectMeta
	pods      map[string]*corev1.Pod
}

func (c *fakeCluster) Ready() error { return c.err }
func (c *fakeCluster) Sandbox(ns, name string) (*metav1.ObjectMeta, bool) {
	s, ok := c.sandboxes[ns+"/"+name]
	return s, ok
}
func (c *fakeCluster) Pod(ns, name string) (*corev1.Pod, bool) {
	p, ok := c.pods[ns+"/"+name]
	return p, ok
}
func (c *fakeCluster) PodByUID(uid string) (*corev1.Pod, bool) {
	for _, p := range c.pods {
		if string(p.UID) == uid {
			return p, true
		}
	}
	return nil, false
}

// fakePolicies selects with policy.Select over a fixed list.
type fakePolicies struct {
	err      error
	policies []*v1alpha1.EgressPolicy
}

func (f *fakePolicies) Policy(ns string, labels map[string]string) (*policy.Policy, error) {
	if f.err != nil {
		return nil, errors.Join(ErrPolicyUnknown, f.err)
	}
	sel, _ := policy.Select(f.policies, ns, labels)
	return policy.Compile(sel), nil
}

// world is one Sandbox "build-7" in "research", claimed by a claim of the
// same name, its pod, and a CA.
type world struct {
	cluster  *fakeCluster
	policies *fakePolicies
	caKey    *ecdsa.PrivateKey
	ca       *x509.Certificate
	id       sandboxcert.Identity
}

func newWorld(t *testing.T) *world {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "sandbox CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour * 24), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	w := &world{caKey: key, ca: ca, id: sandboxcert.Identity{
		Version: 1, Namespace: "research", SandboxName: "build-7", SandboxUID: "sbx-uid", PodUID: "pod-uid",
		ClaimName: "build-7", ClaimUID: "claim-uid",
	}}
	w.cluster = &fakeCluster{
		sandboxes: map[string]*metav1.ObjectMeta{"research/build-7": {Namespace: "research", Name: "build-7", UID: "sbx-uid",
			OwnerReferences: []metav1.OwnerReference{{APIVersion: "extensions.agents.x-k8s.io/v1beta1", Kind: "SandboxClaim",
				Name: "build-7", UID: "claim-uid", Controller: ptr.To(true)}}}},
		pods: map[string]*corev1.Pod{"research/build-7": {ObjectMeta: metav1.ObjectMeta{
			Namespace: "research", Name: "build-7", UID: "pod-uid",
			Labels:          map[string]string{"boxe.dev/profile": "coding", "other": "x", "agents.x-k8s.io/claim-uid": "claim-uid"},
			Annotations:     map[string]string{"agents.x-k8s.io/claim-name": "build-7"},
			OwnerReferences: []metav1.OwnerReference{{APIVersion: "agents.x-k8s.io/v1beta1", Kind: "Sandbox", Name: "build-7", UID: "sbx-uid", Controller: ptr.To(true)}},
		}}},
	}
	p := egressPolicy("research", "coding",
		httpsRule(nil, "api.example.com"),
		passRule([]v1alpha1.Port{443}, "pinned.example.com"),
		httpRule("plain.example.com"))
	p.Spec.SandboxSelector = metav1.LabelSelector{MatchLabels: map[string]string{"boxe.dev/profile": "coding"}}
	w.policies = &fakePolicies{policies: []*v1alpha1.EgressPolicy{p}}
	return w
}

// leaf issues a Sandbox Certificate for id, optionally altered.
func (w *world) leaf(t *testing.T, id sandboxcert.Identity, mutate func(*x509.Certificate)) string {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ext, err := id.Extension()
	if err != nil {
		t.Fatal(err)
	}
	sid, _ := id.SPIFFEID(td)
	u, _ := url.Parse(sid.String())
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		URIs: []*url.URL{u}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true, ExtraExtensions: []pkix.Extension{ext}}
	if mutate != nil {
		mutate(tmpl)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, w.ca, key.Public(), w.caKey)
	if err != nil {
		t.Fatal(err)
	}
	return url.PathEscape(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
}

func (w *world) auth() *Authenticator {
	return &Authenticator{TrustDomain: td, Cluster: w.cluster, Policies: w.policies}
}

func connectReq(cert string) ConnectRequest {
	return ConnectRequest{Method: "CONNECT", Authority: "203.0.113.10:443", PeerCert: cert, Now: now}
}

var _ = types.UID("")
