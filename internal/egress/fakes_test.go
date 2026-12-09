package egress

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/ptr"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/policy"
)

const (
	td         = "boxe.local"
	validToken = "pod-token-build-7"
	podIPStr   = "10.244.1.15"
)

var (
	now   = time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	podIP = netip.MustParseAddr(podIPStr)
)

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

// fakeReviewer validates bearer tokens against a map or returns an error.
type fakeReviewer struct {
	tokens map[string]TokenInfo
	err    error
}

func (r *fakeReviewer) Review(_ context.Context, token string) (TokenInfo, error) {
	if r.err != nil {
		return TokenInfo{}, r.err
	}
	info, ok := r.tokens[token]
	if !ok {
		return TokenInfo{}, fmt.Errorf("%w: unknown token", ErrTokenInvalid)
	}
	return info, nil
}

// world is one Sandbox "build-7" in "research", claimed by a claim of the
// same name, its pod, and a fake TokenReviewer.
type world struct {
	cluster  *fakeCluster
	policies *fakePolicies
	reviewer *fakeReviewer
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{}
	w.cluster = &fakeCluster{
		sandboxes: map[string]*metav1.ObjectMeta{"research/build-7": {Namespace: "research", Name: "build-7", UID: "sbx-uid",
			OwnerReferences: []metav1.OwnerReference{{APIVersion: "extensions.agents.x-k8s.io/v1beta1", Kind: "SandboxClaim",
				Name: "build-7", UID: "claim-uid", Controller: ptr.To(true)}}}},
		pods: map[string]*corev1.Pod{"research/build-7": {
			ObjectMeta: metav1.ObjectMeta{
				Namespace: "research", Name: "build-7", UID: "pod-uid",
				Labels:          map[string]string{"boxe.dev/profile": "coding", "other": "x", "agents.x-k8s.io/claim-uid": "claim-uid"},
				Annotations:     map[string]string{"agents.x-k8s.io/claim-name": "build-7"},
				OwnerReferences: []metav1.OwnerReference{{APIVersion: "agents.x-k8s.io/v1beta1", Kind: "Sandbox", Name: "build-7", UID: "sbx-uid", Controller: ptr.To(true)}},
			},
			Spec:   corev1.PodSpec{RuntimeClassName: ptr.To("kata-qemu"), NodeName: "worker-1"},
			Status: corev1.PodStatus{Phase: corev1.PodRunning, PodIP: podIPStr},
		}},
	}
	w.reviewer = &fakeReviewer{
		tokens: map[string]TokenInfo{
			validToken: {Namespace: "research", PodName: "build-7", PodUID: "pod-uid", ExpiresAt: now.Add(time.Hour)},
		},
	}
	p := egressPolicy("research", "coding",
		httpsRule(nil, "api.example.com"),
		passRule([]v1alpha1.Port{443}, "pinned.example.com"),
		httpRule("plain.example.com"))
	p.Spec.SandboxSelector = metav1.LabelSelector{MatchLabels: map[string]string{"boxe.dev/profile": "coding"}}
	w.policies = &fakePolicies{policies: []*v1alpha1.EgressPolicy{p}}
	return w
}

func (w *world) auth() *Authenticator {
	return &Authenticator{
		TrustDomain:           td,
		AllowedRuntimeClasses: []string{"kata-qemu"},
		Reviewer:              w.reviewer,
		Cluster:               w.cluster,
		Policies:              w.policies,
	}
}

func connectReq(token string) ConnectRequest {
	auth := ""
	if token != "" {
		auth = "Bearer " + token
	}
	return ConnectRequest{
		Method:     "CONNECT",
		Authority:  "203.0.113.10:443",
		AuthHeader: auth,
		SourceIP:   podIP,
		Now:        now,
	}
}

var _ = types.UID("")
