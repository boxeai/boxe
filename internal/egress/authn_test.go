package egress

import (
	"context"
	"errors"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestAuthenticateAccepts(t *testing.T) {
	w := newWorld(t)
	ok, ref := w.auth().Authenticate(context.Background(), connectReq(validToken))
	if ref != nil {
		t.Fatalf("refused: %+v", ref)
	}
	if ok.Identity != "spiffe://boxe.local/ns/research/sandbox/build-7 sbx-uid pod-uid" || ok.Port != 443 ||
		ok.Sandbox.Name != "build-7" || ok.Sandbox.SandboxUID != "sbx-uid" || ok.Sandbox.InstanceUID != "inst-1" {
		t.Fatalf("accepted %+v", ok)
	}
	if !ok.Policy.Selected() {
		t.Fatal("policy not selected")
	}
}

func TestAuthenticateRefusals(t *testing.T) {
	for _, tc := range []struct {
		name   string
		break_ func(*testing.T, *world, *ConnectRequest)
		status int
		reason Reason
		authed bool
	}{
		{"not CONNECT", func(_ *testing.T, _ *world, r *ConnectRequest) { r.Method = "GET" }, 400, ReasonConnectMalformed, false},
		{"extended CONNECT", func(_ *testing.T, _ *world, r *ConnectRequest) { r.Protocol = "websocket" }, 400, ReasonConnectMalformed, false},
		{"path present", func(_ *testing.T, _ *world, r *ConnectRequest) { r.Path = "/" }, 400, ReasonConnectMalformed, false},
		{"hostname authority", func(_ *testing.T, _ *world, r *ConnectRequest) { r.Authority = "api.example.com:443" }, 400, ReasonConnectMalformed, false},
		{"IPv6 authority", func(_ *testing.T, _ *world, r *ConnectRequest) { r.Authority = "[2001:db8::1]:443" }, 400, ReasonConnectMalformed, false},
		{"leading zero", func(_ *testing.T, _ *world, r *ConnectRequest) { r.Authority = "203.0.113.010:443" }, 400, ReasonConnectMalformed, false},
		{"port 0", func(_ *testing.T, _ *world, r *ConnectRequest) { r.Authority = "203.0.113.10:0" }, 400, ReasonConnectMalformed, false},
		{"port too big", func(_ *testing.T, _ *world, r *ConnectRequest) { r.Authority = "203.0.113.10:65536" }, 400, ReasonConnectMalformed, false},
		{"no port", func(_ *testing.T, _ *world, r *ConnectRequest) { r.Authority = "203.0.113.10" }, 400, ReasonConnectMalformed, false},
		{"missing bearer header", func(_ *testing.T, _ *world, r *ConnectRequest) { r.AuthHeader = "" }, 403, ReasonTokenInvalid, false},
		{"basic auth instead of bearer", func(_ *testing.T, _ *world, r *ConnectRequest) { r.AuthHeader = "Basic abc" }, 403, ReasonTokenInvalid, false},
		{"unknown token", func(_ *testing.T, _ *world, r *ConnectRequest) { r.AuthHeader = "Bearer bogus" }, 403, ReasonTokenInvalid, false},
		{"reviewer API error", func(_ *testing.T, w *world, _ *ConnectRequest) { w.reviewer.err = errors.New("apiserver down") }, 503, ReasonIdentityStateUnknown, false},
		{"caches not synced / stale", func(_ *testing.T, w *world, _ *ConnectRequest) { w.cluster.err = errors.New("stale") }, 503, ReasonIdentityStateUnknown, false},
		{"pod gone", func(_ *testing.T, w *world, _ *ConnectRequest) { delete(w.cluster.pods, "research/build-7") }, 403, ReasonPodNotFound, false},
		{"runner pod gone", func(_ *testing.T, w *world, _ *ConnectRequest) { delete(w.cluster.pods, "boxe-system/boxe-runner-w1") }, 403, ReasonPodNotFound, false},
		{"runner pod UID mismatch", func(_ *testing.T, w *world, _ *ConnectRequest) {
			w.cluster.pods["boxe-system/boxe-runner-w1"].UID = "other-runner"
		}, 403, ReasonPodUIDMismatch, false},
		{"non-runner service account", func(_ *testing.T, w *world, _ *ConnectRequest) {
			tok := w.reviewer.tokens[validToken]
			tok.ServiceAccount = "default"
			w.reviewer.tokens[validToken] = tok
		}, 403, ReasonTokenInvalid, false},
		{"pod deleting", func(_ *testing.T, w *world, _ *ConnectRequest) {
			ts := metav1.NewTime(now)
			w.cluster.pods["research/build-7"].DeletionTimestamp = &ts
		}, 403, ReasonPodNotActive, false},
		{"pod succeeded", func(_ *testing.T, w *world, _ *ConnectRequest) {
			w.cluster.pods["research/build-7"].Status.Phase = corev1.PodSucceeded
		}, 403, ReasonPodNotActive, false},
		{"cross-node impersonation refused", func(_ *testing.T, w *world, _ *ConnectRequest) {
			w.cluster.pods["research/build-7"].Spec.NodeName = "worker-2"
		}, 403, ReasonNodeMismatch, false},
		{"token node-name mismatch", func(_ *testing.T, w *world, _ *ConnectRequest) {
			tok := w.reviewer.tokens[validToken]
			tok.NodeName = "worker-2"
			w.reviewer.tokens[validToken] = tok
		}, 403, ReasonNodeMismatch, false},
		{"incomplete runner claim", func(_ *testing.T, _ *world, r *ConnectRequest) {
			r.Runner.PodUID = ""
		}, 403, ReasonTokenInvalid, false},
		{"system namespace", func(_ *testing.T, w *world, r *ConnectRequest) {
			p := w.cluster.pods["research/build-7"]
			p.Namespace = "kube-system"
			w.cluster.pods["kube-system/build-7"] = p
			r.Runner.Namespace = "kube-system"
		}, 403, ReasonSandboxInSystemNamespace, false},
		{"Sandbox gone", func(_ *testing.T, w *world, _ *ConnectRequest) { delete(w.cluster.sandboxes, "research/build-7") }, 403, ReasonSandboxNotFound, false},
		{"ambiguous binding", func(_ *testing.T, w *world, _ *ConnectRequest) {
			w.cluster.pods["research/build-7"].OwnerReferences[0].Controller = nil
		}, 403, ReasonBindingAmbiguous, false},
		{"pod not owned by Sandbox", func(_ *testing.T, w *world, _ *ConnectRequest) {
			w.cluster.pods["research/build-7"].OwnerReferences[0].UID = "someone-else"
		}, 403, ReasonSandboxNotFound, false},
		{"policies unavailable", func(_ *testing.T, w *world, _ *ConnectRequest) { w.policies.err = errors.New("watch failing") }, 503, ReasonPolicyUnknown, true},
		{"no selecting EgressPolicy", func(_ *testing.T, w *world, _ *ConnectRequest) { w.policies.policies = nil }, 403, ReasonNoEgressPolicy, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			r := connectReq(validToken)
			tc.break_(t, w, &r)
			acc, ref := w.auth().Authenticate(context.Background(), r)
			if acc != nil || ref == nil {
				t.Fatalf("accepted=%+v ref=%+v, want refusal %d/%s", acc, ref, tc.status, tc.reason)
			}
			if ref.Status != tc.status || ref.Reason != tc.reason {
				t.Fatalf("got %d/%s (%s), want %d/%s", ref.Status, ref.Reason, ref.Detail, tc.status, tc.reason)
			}
			if tc.authed && ref.Sandbox == nil {
				t.Fatalf("expected Sandbox on refusal")
			}
		})
	}
}
