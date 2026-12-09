package egress

import (
	"crypto/x509"
	"errors"
	"net/url"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/boxeai/boxe/internal/sandboxcert"
)

func TestAuthenticateAccepts(t *testing.T) {
	w := newWorld(t)
	ok, ref := w.auth().Authenticate(connectReq(w.leaf(t, w.id, nil)))
	if ref != nil {
		t.Fatalf("refused: %+v", ref)
	}
	if ok.Identity != "spiffe://boxe.local/ns/research/sandbox/build-7 sbx-uid pod-uid" || ok.Port != 443 ||
		ok.Sandbox.Name != "build-7" || ok.Sandbox.SandboxUID != "sbx-uid" || ok.Sandbox.ClaimUID != "claim-uid" {
		t.Fatalf("accepted %+v", ok)
	}
	if !ok.Policy.Selected() {
		t.Fatal("policy not selected")
	}
}

// Every refusal of tunnel steps 2 to 13, in contract order: each case
// breaks exactly one thing.
func TestAuthenticateRefusals(t *testing.T) {
	for _, tc := range []struct {
		name   string
		break_ func(*testing.T, *world, *ConnectRequest)
		status int
		reason Reason
		authed bool // refusal reports an authenticated sandbox, not peer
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
		{"no certificate", func(_ *testing.T, _ *world, r *ConnectRequest) { r.PeerCert = "" }, 403, ReasonCertificateInvalid, false},
		{"expired since the handshake", func(_ *testing.T, _ *world, r *ConnectRequest) { r.Now = now.Add(2 * time.Hour) }, 403, ReasonCertificateInvalid, false},
		{"not yet valid", func(_ *testing.T, _ *world, r *ConnectRequest) { r.Now = now.Add(-time.Hour) }, 403, ReasonCertificateInvalid, false},
		{"no extension", func(t *testing.T, w *world, r *ConnectRequest) {
			r.PeerCert = w.leaf(t, w.id, func(c *x509.Certificate) { c.ExtraExtensions = nil })
		}, 403, ReasonCertificateInvalid, false},
		{"SPIFFE ID disagrees with the extension", func(t *testing.T, w *world, r *ConnectRequest) {
			r.PeerCert = w.leaf(t, w.id, func(c *x509.Certificate) {
				c.URIs[0], _ = url.Parse("spiffe://boxe.local/ns/research/sandbox/other")
			})
		}, 403, ReasonCertificateInvalid, false},
		{"other trust domain", func(t *testing.T, w *world, r *ConnectRequest) {
			r.PeerCert = w.leaf(t, w.id, func(c *x509.Certificate) {
				c.URIs[0], _ = url.Parse("spiffe://evil.local/ns/research/sandbox/build-7")
			})
		}, 403, ReasonCertificateInvalid, false},
		{"no clientAuth", func(t *testing.T, w *world, r *ConnectRequest) {
			r.PeerCert = w.leaf(t, w.id, func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} })
		}, 403, ReasonCertificateInvalid, false},
		{"garbage certificate", func(_ *testing.T, _ *world, r *ConnectRequest) { r.PeerCert = "%%%" }, 403, ReasonCertificateInvalid, false},
		{"caches not synced", func(_ *testing.T, w *world, _ *ConnectRequest) { w.cluster.err = errors.New("Pod cache not synced") }, 503, ReasonIdentityStateUnknown, false},
		{"Sandbox gone", func(_ *testing.T, w *world, _ *ConnectRequest) { delete(w.cluster.sandboxes, "research/build-7") }, 403, ReasonSandboxNotFound, false},
		{"Sandbox re-created", func(_ *testing.T, w *world, _ *ConnectRequest) {
			w.cluster.sandboxes["research/build-7"] = &metav1.ObjectMeta{Namespace: "research", Name: "build-7", UID: "sbx-uid-2"}
		}, 403, ReasonSandboxUIDMismatch, false},
		{"pod gone", func(_ *testing.T, w *world, _ *ConnectRequest) { delete(w.cluster.pods, "research/build-7") }, 403, ReasonPodNotFound, false},
		{"pod replaced (resume)", func(_ *testing.T, w *world, _ *ConnectRequest) { w.cluster.pods["research/build-7"].UID = "pod-uid-2" }, 403, ReasonPodUIDMismatch, false},
		{"pod deleting", func(_ *testing.T, w *world, _ *ConnectRequest) {
			ts := metav1.NewTime(now)
			w.cluster.pods["research/build-7"].DeletionTimestamp = &ts
		}, 403, ReasonPodNotActive, false},
		{"warm pool, unclaimed", func(_ *testing.T, w *world, _ *ConnectRequest) {
			w.cluster.sandboxes["research/build-7"].OwnerReferences = []metav1.OwnerReference{{APIVersion: "extensions.agents.x-k8s.io/v1beta1", Kind: "SandboxWarmPool", Name: "pool", UID: "pool-uid"}}
			pod := w.cluster.pods["research/build-7"]
			delete(pod.Labels, "agents.x-k8s.io/claim-uid")
			pod.Annotations = nil
		}, 403, ReasonSandboxNotClaimed, false},
		{"no owner (claim orphaned it)", func(_ *testing.T, w *world, _ *ConnectRequest) {
			w.cluster.sandboxes["research/build-7"].OwnerReferences = nil
			pod := w.cluster.pods["research/build-7"]
			delete(pod.Labels, "agents.x-k8s.io/claim-uid")
			pod.Annotations = nil
		}, 403, ReasonSandboxNotClaimed, false},
		{"adoption half-way", func(_ *testing.T, w *world, _ *ConnectRequest) {
			delete(w.cluster.pods["research/build-7"].Labels, "agents.x-k8s.io/claim-uid")
		}, 403, ReasonSandboxNotClaimed, false},
		{"ambiguous", func(_ *testing.T, w *world, _ *ConnectRequest) {
			w.cluster.pods["research/build-7"].Labels["agents.x-k8s.io/warm-pool-sandbox"] = "x"
		}, 403, ReasonBindingAmbiguous, false},
		{"pod not owned by the Sandbox", func(_ *testing.T, w *world, _ *ConnectRequest) {
			w.cluster.pods["research/build-7"].OwnerReferences[0].UID = "someone-else"
		}, 403, ReasonSandboxNotFound, false},
		{"claimed by another claim since the certificate", func(_ *testing.T, w *world, _ *ConnectRequest) {
			w.cluster.sandboxes["research/build-7"].OwnerReferences = []metav1.OwnerReference{{APIVersion: "extensions.agents.x-k8s.io/v1beta1", Kind: "SandboxClaim", Name: "alice", UID: "claim-uid-2"}}
			pod := w.cluster.pods["research/build-7"]
			pod.Labels["agents.x-k8s.io/claim-uid"] = "claim-uid-2"
			pod.Annotations = map[string]string{"agents.x-k8s.io/claim-name": "alice"}
		}, 403, ReasonClaimMismatch, false},
		{"policies unknown", func(_ *testing.T, w *world, _ *ConnectRequest) {
			w.policies.err = errors.New("EgressPolicy cache not synced")
		}, 503, ReasonPolicyUnknown, true},
		{"no policy selects it", func(_ *testing.T, w *world, _ *ConnectRequest) { w.policies.policies = nil }, 403, ReasonNoEgressPolicy, true},
		{"policy selects on a non-boxe label only", func(_ *testing.T, w *world, _ *ConnectRequest) {
			w.policies.policies[0].Spec.SandboxSelector = metav1.LabelSelector{MatchLabels: map[string]string{"other": "x"}}
		}, 403, ReasonNoEgressPolicy, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			r := connectReq(w.leaf(t, w.id, nil))
			tc.break_(t, w, &r)
			ok, ref := w.auth().Authenticate(r)
			if ref == nil {
				t.Fatalf("accepted: %+v", ok)
			}
			if ref.Status != tc.status || ref.Reason != tc.reason {
				t.Fatalf("refused %d %s (%s), want %d %s", ref.Status, ref.Reason, ref.Detail, tc.status, tc.reason)
			}
			wantPeer := !tc.authed && r.PeerCert != "" && r.PeerCert != "%%%"
			if tc.authed != (ref.Sandbox != nil) || wantPeer != (ref.Peer != nil) {
				t.Fatalf("sandbox %+v peer %+v", ref.Sandbox, ref.Peer)
			}
		})
	}
}

func TestAuthenticateClaimed(t *testing.T) {
	w := newWorld(t)
	w.cluster.sandboxes["research/build-7"].OwnerReferences = []metav1.OwnerReference{{APIVersion: "extensions.agents.x-k8s.io/v1beta1", Kind: "SandboxClaim", Name: "alice", UID: "claim-uid"}}
	pod := w.cluster.pods["research/build-7"]
	pod.Labels["agents.x-k8s.io/claim-uid"] = "claim-uid"
	pod.Annotations = map[string]string{"agents.x-k8s.io/claim-name": "alice"}
	id := w.id
	id.ClaimName, id.ClaimUID = "alice", "claim-uid"
	ok, ref := w.auth().Authenticate(connectReq(w.leaf(t, id, nil)))
	if ref != nil {
		t.Fatalf("refused %+v", ref)
	}
	if ok.Sandbox.SPIFFEID != "spiffe://boxe.local/ns/research/sandbox/alice" || ok.Sandbox.ClaimUID != "claim-uid" || ok.Sandbox.Name != "alice" {
		t.Fatalf("%+v", ok.Sandbox)
	}
	// A re-created claim of the same name: same SPIFFE ID, new claim UID.
	pod.Labels["agents.x-k8s.io/claim-uid"] = "claim-uid-2"
	w.cluster.sandboxes["research/build-7"].OwnerReferences[0].UID = "claim-uid-2"
	if _, ref := w.auth().Authenticate(connectReq(w.leaf(t, id, nil))); ref == nil || ref.Reason != ReasonClaimMismatch {
		t.Fatalf("re-created claim: %+v", ref)
	}
}

func TestParsePeerRecordsUnverifiedClaims(t *testing.T) {
	w := newWorld(t)
	id := w.id
	cert := w.leaf(t, id, nil)
	leaf, peer := parsePeer(cert)
	if leaf == nil || peer.URISAN != "spiffe://boxe.local/ns/research/sandbox/build-7" || len(peer.CertSHA256) != 64 {
		t.Fatalf("%+v", peer)
	}
	if _, err := sandboxcert.VerifyLeaf(leaf, td); err != nil {
		t.Fatal(err)
	}
}
