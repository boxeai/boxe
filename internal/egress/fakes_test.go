package egress

import (
	"context"
	"errors"
	"fmt"
	"net/http"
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
	td          = "boxe.local"
	validToken  = "runner-token-worker-1"
	podIPStr    = "10.244.1.15"
	runnerNode1 = "worker-1"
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

// world is one Sandbox "build-7" in "research", its bound pod, and a fake TokenReviewer.
type world struct {
	cluster  *fakeCluster
	policies *fakePolicies
	reviewer *fakeReviewer
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{}
	w.cluster = &fakeCluster{
		sandboxes: map[string]*metav1.ObjectMeta{"research/build-7": {Namespace: "research", Name: "build-7", UID: "sbx-uid"}},
		pods: map[string]*corev1.Pod{
			"research/build-7": {
				ObjectMeta: metav1.ObjectMeta{
					Namespace: "research", Name: "build-7", UID: "pod-uid",
					Labels:          map[string]string{"boxe.ai/profile": "coding", "other": "x"},
					OwnerReferences: []metav1.OwnerReference{{APIVersion: v1alpha1.GroupVersion.String(), Kind: "Sandbox", Name: "build-7", UID: "sbx-uid", Controller: ptr.To(true)}},
				},
				Spec:   corev1.PodSpec{NodeName: runnerNode1},
				Status: corev1.PodStatus{Phase: corev1.PodRunning, PodIP: podIPStr},
			},
			"boxe-system/boxe-runner-w1": {
				ObjectMeta: metav1.ObjectMeta{Namespace: "boxe-system", Name: "boxe-runner-w1", UID: "runner-pod-uid"},
				Spec:       corev1.PodSpec{NodeName: runnerNode1},
				Status:     corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.244.1.2"},
			},
		},
	}
	w.reviewer = &fakeReviewer{
		tokens: map[string]TokenInfo{
			validToken: {
				Namespace:      "boxe-system",
				ServiceAccount: "boxe-runner",
				PodName:        "boxe-runner-w1",
				PodUID:         "runner-pod-uid",
				NodeName:       runnerNode1,
				ExpiresAt:      now.Add(time.Hour),
			},
		},
	}
	p := egressPolicy("research", "coding",
		httpsRule(nil, "api.example.com"),
		passRule([]v1alpha1.Port{443}, "pinned.example.com"),
		httpRule("plain.example.com"))
	p.Spec.SandboxSelector = metav1.LabelSelector{MatchLabels: map[string]string{"boxe.ai/profile": "coding"}}
	w.policies = &fakePolicies{policies: []*v1alpha1.EgressPolicy{p}}
	return w
}

func (w *world) auth() *Authenticator {
	return &Authenticator{
		TrustDomain: td,
		Reviewer:    w.reviewer,
		Cluster:     w.cluster,
		Policies:    w.policies,
	}
}

func defaultRunnerClaim() RunnerClaim {
	return RunnerClaim{
		Namespace:   "research",
		SandboxName: "build-7",
		SandboxUID:  "sbx-uid",
		PodUID:      "pod-uid",
		InstanceUID: "inst-1",
	}
}

func runnerHeaders(h http.Header) http.Header {
	c := defaultRunnerClaim()
	h.Set(HeaderRunnerNamespace, c.Namespace)
	h.Set(HeaderRunnerSandbox, c.SandboxName)
	h.Set(HeaderRunnerSandboxUID, c.SandboxUID)
	h.Set(HeaderRunnerPodUID, c.PodUID)
	h.Set(HeaderRunnerInstanceUID, c.InstanceUID)
	return h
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
		Runner:     defaultRunnerClaim(),
		SourceIP:   podIP,
		Now:        now,
	}
}

var _ = types.UID("")
