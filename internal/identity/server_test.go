package identity

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/url"
	"testing"
	"time"

	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	metadatafake "k8s.io/client-go/metadata/fake"
	"k8s.io/utils/ptr"

	"github.com/boxeai/boxe/api/v1alpha1"
)

const (
	td               = "boxe.local"
	installN         = "boxe-system"
	ns               = "research"
	podName          = "sbx-1"
	second           = "build-7"
	podUID           = "11111111-2222-3333-4444-555555555555"
	sbxUID           = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	myNode           = "boxe-worker"
	otherComponentID = "spiffe://boxe.local/ns/boxe-system/sa/boxe-controller"
)

type fixture struct {
	pods *fake.Clientset
	sbx  *metadatafake.FakeMetadataClient
	srv  *Server
	now  time.Time
}

func newFixture(t *testing.T, pods []runtime.Object, sandboxes []runtime.Object) *fixture {
	t.Helper()
	ps := fake.NewSimpleClientset(pods...)
	ms := metadatafake.NewSimpleMetadataClient(metadatafake.NewTestScheme())
	for _, o := range sandboxes {
		s := o.(*metav1.PartialObjectMetadata)
		if err := ms.Tracker().Create(SandboxGVR, s, s.Namespace); err != nil {
			t.Fatal(err)
		}
	}
	srv, err := NewServer(td, installN, ps, ms, []string{"kata-qemu"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	srv.now = func() time.Time { return now }
	return &fixture{pods: ps, sbx: ms, srv: srv, now: now}
}

func boundPod(mutate ...func(*corev1.Pod)) *corev1.Pod {
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns, Name: podName, UID: podUID,
			OwnerReferences: []metav1.OwnerReference{{APIVersion: v1alpha1.GroupVersion.String(), Kind: "Sandbox", Name: podName, UID: sbxUID, Controller: ptr.To(true)}},
		},
		Spec:   corev1.PodSpec{NodeName: myNode, RuntimeClassName: ptr.To("kata-qemu")},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	for _, m := range mutate {
		m(p)
	}
	return p
}

func secondPod() *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns, Name: second, UID: "4e1f2a3b-5c6d-4e7f-8a9b-0c1d2e3f4a05",
			OwnerReferences: []metav1.OwnerReference{{APIVersion: v1alpha1.GroupVersion.String(), Kind: "Sandbox", Name: second, UID: secondUID, Controller: ptr.To(true)}},
		},
		Spec:   corev1.PodSpec{NodeName: myNode, RuntimeClassName: ptr.To("kata-qemu")},
		Status: corev1.PodStatus{Phase: corev1.PodPending},
	}
}

func sandbox(name string, uid types.UID, owners ...metav1.OwnerReference) *metav1.PartialObjectMetadata {
	return &metav1.PartialObjectMetadata{
		TypeMeta: metav1.TypeMeta{APIVersion: v1alpha1.GroupVersion.String(), Kind: "Sandbox"},
		ObjectMeta: metav1.ObjectMeta{
			Namespace:       ns,
			Name:            name,
			UID:             uid,
			OwnerReferences: owners,
		},
	}
}

func p256(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func callerCert(t *testing.T, uris []string, exts []pkix.Extension) *x509.Certificate {
	t.Helper()
	var parsed []*url.URL
	for _, s := range uris {
		u, err := url.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		parsed = append(parsed, u)
	}
	return &x509.Certificate{URIs: parsed, Extensions: exts}
}

func asCaller(cert *x509.Certificate) context.Context {
	return peer.NewContext(context.Background(), &peer.Peer{
		AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}},
	})
}

func TestNewServerRequiresRuntimeClasses(t *testing.T) {
	if _, err := NewServer(td, installN, nil, nil, nil); err == nil {
		t.Fatal("expected error with no sandboxRuntimeClasses")
	}
}

func randomSerial() (*big.Int, error) {
	for {
		b := make([]byte, 16)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		b[0] &= 0x7f
		if n := new(big.Int).SetBytes(b); n.Sign() > 0 {
			return n, nil
		}
	}
}
