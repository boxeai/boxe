package ingress

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/sandboxbinding"
	"github.com/boxeai/boxe/internal/sandboxtoken"
)

const (
	td     = "boxe.local"
	domain = "sandboxes.internal"
	issuer = "https://boxe-identity-issuer.boxe-system.svc"
	teamNS = "research"
)

func ptr[T any](v T) *T { return &v }

type fakeCluster struct {
	mu        sync.Mutex
	ready     error
	pods      map[string]*corev1.Pod
	sandboxes map[string]*metav1.ObjectMeta
	nodes     map[string]netip.Addr
}

func newCluster() *fakeCluster {
	return &fakeCluster{pods: map[string]*corev1.Pod{}, sandboxes: map[string]*metav1.ObjectMeta{},
		nodes: map[string]netip.Addr{"boxe-worker": netip.MustParseAddr("172.18.0.3")}}
}

func (f *fakeCluster) Ready() error { f.mu.Lock(); defer f.mu.Unlock(); return f.ready }
func (f *fakeCluster) Pod(ns, name string) *corev1.Pod {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.pods[ns+"/"+name]
}
func (f *fakeCluster) PodsByClaimName(ns, claim string) []*corev1.Pod {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []*corev1.Pod
	for _, p := range f.pods {
		if p.Namespace == ns && p.Annotations[sandboxbinding.AnnotationClaimName] == claim {
			out = append(out, p)
		}
	}
	return out
}
func (f *fakeCluster) Sandbox(ns, name string) *metav1.ObjectMeta {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sandboxes[ns+"/"+name]
}
func (f *fakeCluster) NodeAddress(name string) (netip.Addr, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a, ok := f.nodes[name]
	return a, ok
}

// add puts a Sandbox and its running pod on boxe-worker. claim "" and pool
// "" make a Sandbox no claim owns (no identity); pool non-empty makes it an
// unclaimed warm-pool Sandbox.
func (f *fakeCluster) add(name, uid, claim, claimUID, pool string, labels map[string]string, ports ...int32) *corev1.Pod {
	f.mu.Lock()
	defer f.mu.Unlock()
	sbx := &metav1.ObjectMeta{Namespace: teamNS, Name: name, UID: types.UID(uid)}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: teamNS, Name: name, UID: types.UID("pod-" + uid),
			Labels: map[string]string{}, Annotations: map[string]string{},
			OwnerReferences: []metav1.OwnerReference{{APIVersion: "agents.x-k8s.io/v1beta1", Kind: "Sandbox",
				Name: name, UID: types.UID(uid), Controller: ptr(true)}}},
		Spec:   corev1.PodSpec{NodeName: "boxe-worker"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.244.1.9"},
	}
	for k, v := range labels {
		pod.Labels[k] = v
	}
	var cp []corev1.ContainerPort
	for _, p := range ports {
		cp = append(cp, corev1.ContainerPort{ContainerPort: p})
	}
	pod.Spec.Containers = []corev1.Container{{Name: "c", Ports: cp}}
	switch {
	case claim != "":
		sbx.OwnerReferences = []metav1.OwnerReference{{APIVersion: "extensions.agents.x-k8s.io/v1beta1", Kind: "SandboxClaim", Name: claim, UID: types.UID(claimUID)}}
		pod.Labels[sandboxbinding.LabelClaimUID] = claimUID
		pod.Annotations[sandboxbinding.AnnotationClaimName] = claim
	case pool != "":
		sbx.OwnerReferences = []metav1.OwnerReference{{APIVersion: "extensions.agents.x-k8s.io/v1beta1", Kind: "SandboxWarmPool", Name: pool, UID: "pool-uid"}}
		pod.Labels[sandboxbinding.LabelWarmPoolSandbox] = "x"
	}
	f.pods[teamNS+"/"+name] = pod
	f.sandboxes[teamNS+"/"+name] = sbx
	return pod
}

func (f *fakeCluster) del(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.pods, teamNS+"/"+name)
	delete(f.sandboxes, teamNS+"/"+name)
}

type fakePolicies struct {
	ready error
	list  []*v1alpha1.IngressPolicy
}

func (f *fakePolicies) PoliciesReady() error { return f.ready }
func (f *fakePolicies) Policies(ns string) ([]*v1alpha1.IngressPolicy, error) {
	if f.ready != nil {
		return nil, f.ready
	}
	var out []*v1alpha1.IngressPolicy
	for _, p := range f.list {
		if p.Namespace == ns {
			out = append(out, p)
		}
	}
	return out, nil
}

// syncBuffer collects event lines.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) events(t *testing.T) []map[string]any {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(s.b.String()), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("event %q: %v", l, err)
		}
		out = append(out, m)
	}
	s.b.Reset()
	return out
}

// peerAttr is the verified peer chain Envoy hands the ext_proc for cert: its whole chain.
func peerAttr(cert *tls.Certificate) string {
	var b []byte
	for _, der := range cert.Certificate {
		b = append(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	return url.PathEscape(string(b))
}

func mintToken(t *testing.T, p *sandboxtoken.Pool, sub, aud string, sc sandboxtoken.SandboxClaim, iat time.Time) string {
	t.Helper()
	c, err := sandboxtoken.NewClaims(issuer, sub, aud, sc, iat, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := p.Sign(c)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}
