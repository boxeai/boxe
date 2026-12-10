package identity

import (
	"context"
	"crypto/rsa"
	"errors"
	"maps"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	identityv1 "github.com/boxeai/boxe/api/proto/boxe/identity/v1"
	"github.com/boxeai/boxe/internal/sandboxbinding"
	"github.com/boxeai/boxe/internal/sandboxtoken"
)

const (
	testIssuer = "https://issuer.boxe.test"
	testAud    = "sts.amazonaws.com"
	egressID   = "spiffe://boxe.local/ns/boxe-system/sa/boxe-egress"
	awsID      = "spiffe://boxe.local/ns/boxe-system/sa/boxe-credprovider-aws"
	secondUID  = "0b5e7c3a-9d2f-4a1b-8c6e-3f4a5b6c7d08"
)

// tokenReasons are the FailureReasons MintSandboxToken can return.
var tokenReasons = []identityv1.FailureReason{
	identityv1.FailureReason_CALLER_NOT_TOKEN_MINTER, identityv1.FailureReason_REQUEST_INVALID,
	identityv1.FailureReason_SANDBOX_NOT_FOUND, identityv1.FailureReason_SANDBOX_UID_MISMATCH,
	identityv1.FailureReason_POD_NOT_FOUND, identityv1.FailureReason_POD_NOT_RUNNING,
	identityv1.FailureReason_SANDBOX_NOT_CLAIMED, identityv1.FailureReason_BINDING_AMBIGUOUS,
	identityv1.FailureReason_RUNTIME_CLASS_NOT_ALLOWED, identityv1.FailureReason_SANDBOX_IN_SYSTEM_NAMESPACE,
	identityv1.FailureReason_DEPENDENCY_UNAVAILABLE, identityv1.FailureReason_SIGNING_FAILED,
}

var (
	rsaOnce sync.Once
	rsaKeys []*sandboxtoken.Key
)

// tokenKey returns one of two shared 2048-bit signing keys, as a fresh copy.
func tokenKey(t *testing.T, i int) *sandboxtoken.Key {
	t.Helper()
	rsaOnce.Do(func() {
		for range 2 {
			k, err := sandboxtoken.GenerateKey(sandboxtoken.MinKeyBits, time.Now())
			if err != nil {
				panic(err)
			}
			rsaKeys = append(rsaKeys, k)
		}
	})
	k := *rsaKeys[i]
	return &k
}

// tokenKeys is a TokenKeySource whose pool a test can swap.
type tokenKeys struct {
	p atomic.Pointer[sandboxtoken.Pool]
}

func (s *tokenKeys) Current() *sandboxtoken.Pool { return s.p.Load() }

func newTokenKeys(t *testing.T, keys ...*sandboxtoken.Key) *tokenKeys {
	t.Helper()
	p, err := sandboxtoken.NewPool(keys[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range keys[1:] {
		if err := p.Add(k); err != nil {
			t.Fatal(err)
		}
	}
	s := &tokenKeys{}
	s.p.Store(p)
	return s
}

func tokenFixture(t *testing.T) (*fixture, *tokenKeys) {
	t.Helper()
	runningSecond := secondPod()
	runningSecond.Status.Phase = corev1.PodRunning
	f := newFixture(t,
		[]runtime.Object{claimedPod(), runningSecond},
		[]runtime.Object{sandbox(podName, sbxUID, claimOwner), sandbox(second, secondUID, secondOwner)})
	keys := newTokenKeys(t, tokenKey(t, 0))
	if err := f.srv.EnableTokens(testIssuer, keys); err != nil {
		t.Fatal(err)
	}
	return f, keys
}

func minterCtx(t *testing.T, id string) context.Context {
	return asCaller(callerCert(t, []string{id}, nil))
}

func tokenRequest(mutate ...func(*identityv1.MintSandboxTokenRequest)) *identityv1.MintSandboxTokenRequest {
	r := &identityv1.MintSandboxTokenRequest{Namespace: ns, SandboxName: podName, SandboxUid: sbxUID, Audience: testAud, ExpirationSeconds: 900}
	for _, m := range mutate {
		m(r)
	}
	return r
}

func TestMintSandboxTokenClaimed(t *testing.T) {
	for _, caller := range []string{egressID, awsID} {
		t.Run(caller, func(t *testing.T) {
			f, keys := tokenFixture(t)
			resp, err := f.srv.MintSandboxToken(minterCtx(t, caller), tokenRequest())
			if err != nil {
				t.Fatal(err)
			}
			pool := keys.Current()
			c, err := sandboxtoken.Verify(resp.Token, pool.PublicKeys(), testIssuer, testAud, f.now)
			if err != nil {
				t.Fatal(err)
			}
			now := f.now.Truncate(time.Second)
			want := sandboxtoken.SandboxClaim{Namespace: ns, SandboxName: podName, SandboxUID: sbxUID, ClaimName: claimNm, ClaimUID: claimUID}
			if c.Issuer != testIssuer || c.Subject != "spiffe://boxe.local/ns/research/sandbox/alice-1" || c.Audience != testAud ||
				!c.IssuedAt.Equal(now) || !c.Expiry.Equal(now.Add(900*time.Second)) || !c.NotBefore.Equal(now.Add(-time.Minute)) || c.Sandbox != want {
				t.Fatalf("claims %+v", c)
			}
			if resp.KeyId != pool.Active || !resp.ExpireTime.AsTime().Equal(c.Expiry) || !resp.IssuedAt.AsTime().Equal(c.IssuedAt) {
				t.Fatalf("response %v", resp)
			}
			wantID := &identityv1.SandboxIdentity{SpiffeId: c.Subject, Namespace: ns, SandboxName: podName, SandboxUid: sbxUID, PodUid: podUID, ClaimName: claimNm, ClaimUid: claimUID}
			if resp.Identity.String() != wantID.String() {
				t.Fatalf("identity %v, want %v", resp.Identity, wantID)
			}
			var verbs []string
			for _, a := range append(f.sbx.Actions(), f.pods.Actions()...) {
				verbs = append(verbs, a.GetVerb()+" "+a.GetResource().Resource)
			}
			if !slices.Equal(verbs, []string{"get sandboxes", "get pods"}) {
				t.Fatalf("API calls %v", verbs)
			}
		})
	}
}

func TestMintSandboxTokenSecondAndLifetimes(t *testing.T) {
	f, keys := tokenFixture(t)
	for _, secs := range []int64{300, 3600} {
		resp, err := f.srv.MintSandboxToken(minterCtx(t, egressID), tokenRequest(func(r *identityv1.MintSandboxTokenRequest) {
			r.SandboxName, r.SandboxUid, r.ExpirationSeconds, r.Audience = second, secondUID, secs, "https://api.example.com/x"
		}))
		if err != nil {
			t.Fatal(err)
		}
		c, err := sandboxtoken.Verify(resp.Token, keys.Current().PublicKeys(), testIssuer, "https://api.example.com/x", f.now)
		if err != nil {
			t.Fatal(err)
		}
		if c.Subject != "spiffe://boxe.local/ns/research/sandbox/build-7" || c.Sandbox.ClaimName != second ||
			c.Sandbox.ClaimUID != secondClaimUID || c.Sandbox.SandboxUID != secondUID ||
			c.Expiry.Sub(c.IssuedAt) != time.Duration(secs)*time.Second {
			t.Fatalf("claims %+v", c)
		}
	}
}

func assertTokenRefused(t *testing.T, err error, code codes.Code, reason identityv1.FailureReason, req *identityv1.MintSandboxTokenRequest) {
	t.Helper()
	st, ok := status.FromError(err)
	if !ok || err == nil {
		t.Fatalf("not a status: %v", err)
	}
	if st.Code() != code {
		t.Fatalf("code = %s (%s), want %s", st.Code(), st.Message(), code)
	}
	if len(st.Details()) != 1 {
		t.Fatalf("details = %v", st.Details())
	}
	info, ok := st.Details()[0].(*errdetails.ErrorInfo)
	if !ok || info.Domain != ErrorDomain || info.Reason != reason.String() {
		t.Fatalf("ErrorInfo %v, want %s", st.Details()[0], reason)
	}
	want := map[string]string{"namespace": req.GetNamespace(), "sandbox_name": req.GetSandboxName()}
	if !maps.Equal(info.Metadata, want) {
		t.Fatalf("metadata = %v, want %v", info.Metadata, want)
	}
	for _, secret := range []string{podUID, sbxUID, myNode} {
		if strings.Contains(st.Message(), secret) {
			t.Fatalf("message %q leaks %q", st.Message(), secret)
		}
	}
}

func TestMintSandboxTokenChecks(t *testing.T) {
	type tc struct {
		name   string
		ctx    func(t *testing.T) context.Context
		req    *identityv1.MintSandboxTokenRequest
		setup  func(t *testing.T, f *fixture, k *tokenKeys)
		code   codes.Code
		reason identityv1.FailureReason
	}
	as := func(uris ...string) func(t *testing.T) context.Context {
		return func(t *testing.T) context.Context { return asCaller(callerCert(t, uris, nil)) }
	}
	req := func(m func(*identityv1.MintSandboxTokenRequest)) *identityv1.MintSandboxTokenRequest {
		return tokenRequest(m)
	}
	setPod := func(p *corev1.Pod) func(t *testing.T, f *fixture, _ *tokenKeys) {
		return func(t *testing.T, f *fixture, _ *tokenKeys) {
			if err := f.pods.Tracker().Update(corev1.SchemeGroupVersion.WithResource("pods"), p, p.Namespace); err != nil {
				t.Fatal(err)
			}
		}
	}
	deletePod := func(t *testing.T, f *fixture, _ *tokenKeys) {
		if err := f.pods.Tracker().Delete(corev1.SchemeGroupVersion.WithResource("pods"), ns, podName); err != nil {
			t.Fatal(err)
		}
	}
	setSandbox := func(s *metav1.PartialObjectMetadata) func(t *testing.T, f *fixture, _ *tokenKeys) {
		return func(t *testing.T, f *fixture, _ *tokenKeys) {
			if err := f.sbx.Tracker().Update(SandboxGVR, s, s.Namespace); err != nil {
				t.Fatal(err)
			}
		}
	}
	failGet := func(resource string) func(t *testing.T, f *fixture, _ *tokenKeys) {
		return func(t *testing.T, f *fixture, _ *tokenKeys) {
			react := func(k8stesting.Action) (bool, runtime.Object, error) { return true, nil, errors.New("etcd is on fire") }
			if resource == "pods" {
				f.pods.PrependReactor("get", "pods", react)
			} else {
				f.sbx.PrependReactor("get", "sandboxes", react)
			}
		}
	}
	setKeys := func(p *sandboxtoken.Pool) func(t *testing.T, f *fixture, k *tokenKeys) {
		return func(t *testing.T, f *fixture, k *tokenKeys) { k.p.Store(p) }
	}
	now := metav1.Now()

	cases := []tc{
		// 1. Caller.
		{name: "no peer", ctx: func(*testing.T) context.Context { return context.Background() }, code: codes.PermissionDenied, reason: identityv1.FailureReason_CALLER_NOT_TOKEN_MINTER},
		{name: "peer without TLS", ctx: func(*testing.T) context.Context {
			return peer.NewContext(context.Background(), &peer.Peer{Addr: &net.TCPAddr{}})
		}, code: codes.PermissionDenied, reason: identityv1.FailureReason_CALLER_NOT_TOKEN_MINTER},
		{name: "boxe-controller", ctx: as(otherComponentID), code: codes.PermissionDenied, reason: identityv1.FailureReason_CALLER_NOT_TOKEN_MINTER},
		{name: "boxe-identity", ctx: as("spiffe://boxe.local/ns/boxe-system/sa/boxe-identity"), code: codes.PermissionDenied, reason: identityv1.FailureReason_CALLER_NOT_TOKEN_MINTER},
		{name: "boxe-egress in another namespace", ctx: as("spiffe://boxe.local/ns/research/sa/boxe-egress"), code: codes.PermissionDenied, reason: identityv1.FailureReason_CALLER_NOT_TOKEN_MINTER},
		{name: "boxe-egress of another trust domain", ctx: as("spiffe://example.org/ns/boxe-system/sa/boxe-egress"), code: codes.PermissionDenied, reason: identityv1.FailureReason_CALLER_NOT_TOKEN_MINTER},
		{name: "prefix of boxe-egress", ctx: as("spiffe://boxe.local/ns/boxe-system/sa/boxe-egress-x"), code: codes.PermissionDenied, reason: identityv1.FailureReason_CALLER_NOT_TOKEN_MINTER},
		{name: "a Sandbox", ctx: as("spiffe://boxe.local/ns/research/sandbox/alice-1"), code: codes.PermissionDenied, reason: identityv1.FailureReason_CALLER_NOT_TOKEN_MINTER},
		{name: "two URI SANs", ctx: as(egressID, awsID), code: codes.PermissionDenied, reason: identityv1.FailureReason_CALLER_NOT_TOKEN_MINTER},
		{name: "no URI SAN", ctx: as(), code: codes.PermissionDenied, reason: identityv1.FailureReason_CALLER_NOT_TOKEN_MINTER},
		{name: "not a SPIFFE ID", ctx: as("https://boxe.local/ns/boxe-system/sa/boxe-egress"), code: codes.PermissionDenied, reason: identityv1.FailureReason_CALLER_NOT_TOKEN_MINTER},
		{name: "wrong caller, empty request: caller first", ctx: as(otherComponentID), req: &identityv1.MintSandboxTokenRequest{}, code: codes.PermissionDenied, reason: identityv1.FailureReason_CALLER_NOT_TOKEN_MINTER},

		// 2. Request fields.
		{name: "empty request", req: &identityv1.MintSandboxTokenRequest{}, code: codes.InvalidArgument, reason: identityv1.FailureReason_REQUEST_INVALID},
		{name: "no namespace", req: req(func(r *identityv1.MintSandboxTokenRequest) { r.Namespace = "" }), code: codes.InvalidArgument, reason: identityv1.FailureReason_REQUEST_INVALID},
		{name: "namespace not a label", req: req(func(r *identityv1.MintSandboxTokenRequest) { r.Namespace = "a.b" }), code: codes.InvalidArgument, reason: identityv1.FailureReason_REQUEST_INVALID},
		{name: "no Sandbox name", req: req(func(r *identityv1.MintSandboxTokenRequest) { r.SandboxName = "" }), code: codes.InvalidArgument, reason: identityv1.FailureReason_REQUEST_INVALID},
		{name: "Sandbox name with slash", req: req(func(r *identityv1.MintSandboxTokenRequest) { r.SandboxName = "a/b" }), code: codes.InvalidArgument, reason: identityv1.FailureReason_REQUEST_INVALID},
		{name: "no Sandbox UID", req: req(func(r *identityv1.MintSandboxTokenRequest) { r.SandboxUid = "" }), code: codes.InvalidArgument, reason: identityv1.FailureReason_REQUEST_INVALID},
		{name: "Sandbox UID with odd characters", req: req(func(r *identityv1.MintSandboxTokenRequest) { r.SandboxUid = "x/../y" }), code: codes.InvalidArgument, reason: identityv1.FailureReason_REQUEST_INVALID},
		{name: "no audience", req: req(func(r *identityv1.MintSandboxTokenRequest) { r.Audience = "" }), code: codes.InvalidArgument, reason: identityv1.FailureReason_REQUEST_INVALID},
		{name: "audience with a space", req: req(func(r *identityv1.MintSandboxTokenRequest) { r.Audience = "a b" }), code: codes.InvalidArgument, reason: identityv1.FailureReason_REQUEST_INVALID},
		{name: "audience with a control character", req: req(func(r *identityv1.MintSandboxTokenRequest) { r.Audience = "a\nb" }), code: codes.InvalidArgument, reason: identityv1.FailureReason_REQUEST_INVALID},
		{name: "audience not ASCII", req: req(func(r *identityv1.MintSandboxTokenRequest) { r.Audience = "stś" }), code: codes.InvalidArgument, reason: identityv1.FailureReason_REQUEST_INVALID},
		{name: "audience over 256 bytes", req: req(func(r *identityv1.MintSandboxTokenRequest) { r.Audience = strings.Repeat("a", 257) }), code: codes.InvalidArgument, reason: identityv1.FailureReason_REQUEST_INVALID},
		{name: "no expiration", req: req(func(r *identityv1.MintSandboxTokenRequest) { r.ExpirationSeconds = 0 }), code: codes.InvalidArgument, reason: identityv1.FailureReason_REQUEST_INVALID},
		{name: "expiration 299 s", req: req(func(r *identityv1.MintSandboxTokenRequest) { r.ExpirationSeconds = 299 }), code: codes.InvalidArgument, reason: identityv1.FailureReason_REQUEST_INVALID},
		{name: "expiration 3601 s", req: req(func(r *identityv1.MintSandboxTokenRequest) { r.ExpirationSeconds = 3601 }), code: codes.InvalidArgument, reason: identityv1.FailureReason_REQUEST_INVALID},
		{name: "negative expiration", req: req(func(r *identityv1.MintSandboxTokenRequest) { r.ExpirationSeconds = -900 }), code: codes.InvalidArgument, reason: identityv1.FailureReason_REQUEST_INVALID},
		{name: "overflowing expiration", req: req(func(r *identityv1.MintSandboxTokenRequest) { r.ExpirationSeconds = 1 << 62 }), code: codes.InvalidArgument, reason: identityv1.FailureReason_REQUEST_INVALID},
		{name: "bad request for a missing Sandbox: fields first", req: req(func(r *identityv1.MintSandboxTokenRequest) { r.SandboxName, r.Audience = "nope", "" }), code: codes.InvalidArgument, reason: identityv1.FailureReason_REQUEST_INVALID},

		// 3. The Sandbox.
		{name: "Sandbox not found", req: req(func(r *identityv1.MintSandboxTokenRequest) { r.SandboxName = "nope" }), code: codes.NotFound, reason: identityv1.FailureReason_SANDBOX_NOT_FOUND},
		{name: "Sandbox in another namespace", req: req(func(r *identityv1.MintSandboxTokenRequest) { r.Namespace = "other" }), code: codes.NotFound, reason: identityv1.FailureReason_SANDBOX_NOT_FOUND},
		{name: "Sandbox read fails", setup: failGet("sandboxes"), code: codes.Unavailable, reason: identityv1.FailureReason_DEPENDENCY_UNAVAILABLE},

		// 4. The Sandbox's UID.
		{name: "re-created Sandbox (new UID)", setup: setSandbox(sandbox(podName, "a9f0e2b1-0000-4000-8000-000000000001", claimOwner)), code: codes.Aborted, reason: identityv1.FailureReason_SANDBOX_UID_MISMATCH},
		{name: "caller's UID is stale", req: req(func(r *identityv1.MintSandboxTokenRequest) { r.SandboxUid = "a9f0e2b1-0000-4000-8000-000000000001" }), code: codes.Aborted, reason: identityv1.FailureReason_SANDBOX_UID_MISMATCH},
		{name: "wrong UID of a Sandbox with no pod: UID first", setup: deletePod, req: req(func(r *identityv1.MintSandboxTokenRequest) { r.SandboxUid = "other" }), code: codes.Aborted, reason: identityv1.FailureReason_SANDBOX_UID_MISMATCH},

		// 5. The pod.
		{name: "Sandbox has no pod (suspended)", setup: deletePod, code: codes.NotFound, reason: identityv1.FailureReason_POD_NOT_FOUND},
		{name: "pod read fails", setup: failGet("pods"), code: codes.Unavailable, reason: identityv1.FailureReason_DEPENDENCY_UNAVAILABLE},

		// 6. Running.
		{name: "pod pending", setup: setPod(claimedPod(func(p *corev1.Pod) { p.Status.Phase = corev1.PodPending })), code: codes.FailedPrecondition, reason: identityv1.FailureReason_POD_NOT_RUNNING},
		{name: "pod terminating", setup: setPod(claimedPod(func(p *corev1.Pod) { p.DeletionTimestamp = &now })), code: codes.FailedPrecondition, reason: identityv1.FailureReason_POD_NOT_RUNNING},
		{name: "pod succeeded", setup: setPod(claimedPod(func(p *corev1.Pod) { p.Status.Phase = corev1.PodSucceeded })), code: codes.FailedPrecondition, reason: identityv1.FailureReason_POD_NOT_RUNNING},
		{name: "pod failed", setup: setPod(claimedPod(func(p *corev1.Pod) { p.Status.Phase = corev1.PodFailed })), code: codes.FailedPrecondition, reason: identityv1.FailureReason_POD_NOT_RUNNING},
		{name: "pod phase unknown", setup: setPod(claimedPod(func(p *corev1.Pod) { p.Status.Phase = corev1.PodUnknown })), code: codes.FailedPrecondition, reason: identityv1.FailureReason_POD_NOT_RUNNING},
		{name: "pod pending and unclaimed: running first", setup: setPod(claimedPod(func(p *corev1.Pod) { p.Status.Phase = corev1.PodPending; p.Labels = nil })),
			code: codes.FailedPrecondition, reason: identityv1.FailureReason_POD_NOT_RUNNING},

		// 7. The binding.
		{name: "pod has no owner", setup: setPod(claimedPod(func(p *corev1.Pod) { p.OwnerReferences = nil })), code: codes.NotFound, reason: identityv1.FailureReason_SANDBOX_NOT_FOUND},
		{name: "pod owned by the previous Sandbox", setup: setPod(claimedPod(func(p *corev1.Pod) { p.OwnerReferences[0].UID = "old-sandbox-uid" })), code: codes.NotFound, reason: identityv1.FailureReason_SANDBOX_NOT_FOUND},
		{name: "unclaimed warm-pool Sandbox", setup: func(t *testing.T, f *fixture, k *tokenKeys) {
			setPod(claimedPod(func(p *corev1.Pod) {
				p.Labels = map[string]string{sandboxbinding.LabelWarmPoolSandbox: "x"}
				p.Annotations = nil
			}))(t, f, k)
			setSandbox(sandbox(podName, sbxUID, poolOwner))(t, f, k)
		}, code: codes.FailedPrecondition, reason: identityv1.FailureReason_SANDBOX_NOT_CLAIMED},
		{name: "Sandbox with no owner", setup: func(t *testing.T, f *fixture, k *tokenKeys) {
			setPod(claimedPod(func(p *corev1.Pod) { p.Labels, p.Annotations = nil, nil }))(t, f, k)
			setSandbox(sandbox(podName, sbxUID))(t, f, k)
		}, code: codes.FailedPrecondition, reason: identityv1.FailureReason_SANDBOX_NOT_CLAIMED},
		{name: "adoption in progress", setup: setPod(claimedPod(func(p *corev1.Pod) { p.Labels = nil })), code: codes.FailedPrecondition, reason: identityv1.FailureReason_SANDBOX_NOT_CLAIMED},
		{name: "claim UID label of another claim", setup: setPod(claimedPod(func(p *corev1.Pod) { p.Labels[sandboxbinding.LabelClaimUID] = "other" })),
			code: codes.FailedPrecondition, reason: identityv1.FailureReason_BINDING_AMBIGUOUS},
		{name: "claim and warm pool owners", setup: setSandbox(sandbox(podName, sbxUID, claimOwner, poolOwner)), code: codes.FailedPrecondition, reason: identityv1.FailureReason_BINDING_AMBIGUOUS},

		// 8. RuntimeClass and system namespace.
		{name: "disallowed runtimeClass", setup: setPod(claimedPod(func(p *corev1.Pod) { p.Spec.RuntimeClassName = ptr.To("runc") })), code: codes.PermissionDenied, reason: identityv1.FailureReason_RUNTIME_CLASS_NOT_ALLOWED},
		{name: "unset runtimeClass", setup: setPod(claimedPod(func(p *corev1.Pod) { p.Spec.RuntimeClassName = nil })), code: codes.PermissionDenied, reason: identityv1.FailureReason_RUNTIME_CLASS_NOT_ALLOWED},
		{name: "pod in kube-system", req: req(func(r *identityv1.MintSandboxTokenRequest) { r.Namespace = "kube-system" }), setup: func(t *testing.T, f *fixture, _ *tokenKeys) {
			p := claimedPod(func(p *corev1.Pod) { p.Namespace = "kube-system" })
			s := sandbox(podName, sbxUID, claimOwner)
			s.Namespace = "kube-system"
			_ = f.pods.Tracker().Add(p)
			_ = f.sbx.Tracker().Create(SandboxGVR, s, s.Namespace)
		}, code: codes.PermissionDenied, reason: identityv1.FailureReason_SANDBOX_IN_SYSTEM_NAMESPACE},

		// 9. Signing.
		{name: "keys not loaded", setup: setKeys(nil), code: codes.Unavailable, reason: identityv1.FailureReason_DEPENDENCY_UNAVAILABLE},
		{name: "tokens not enabled", setup: func(t *testing.T, f *fixture, _ *tokenKeys) { f.srv.tokenKeys, f.srv.issuer = nil, "" },
			code: codes.Unavailable, reason: identityv1.FailureReason_DEPENDENCY_UNAVAILABLE},
		{name: "pool with no active key", setup: func(t *testing.T, f *fixture, k *tokenKeys) {
			k.p.Store(&sandboxtoken.Pool{Keys: []*sandboxtoken.Key{tokenKey(t, 0)}, Active: "gone"})
		}, code: codes.Unavailable, reason: identityv1.FailureReason_DEPENDENCY_UNAVAILABLE},
		{name: "signature does not verify", setup: func(t *testing.T, f *fixture, k *tokenKeys) {
			// The private key's public half is another key's: what it signs
			// fails the published key.
			bad := tokenKey(t, 0)
			priv := *bad.SigningKey
			priv.PublicKey = rsa.PublicKey{N: tokenKey(t, 1).SigningKey.N, E: priv.E}
			priv.Precomputed = rsa.PrecomputedValues{}
			bad.SigningKey = &priv
			k.p.Store(&sandboxtoken.Pool{Keys: []*sandboxtoken.Key{bad}, Active: bad.ID})
		}, code: codes.Internal, reason: identityv1.FailureReason_SIGNING_FAILED},
	}
	seen := map[string]bool{}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f, k := tokenFixture(t)
			if c.setup != nil {
				c.setup(t, f, k)
			}
			ctx := minterCtx(t, egressID)
			if c.ctx != nil {
				ctx = c.ctx(t)
			}
			r := tokenRequest()
			if c.req != nil {
				r = c.req
			}
			resp, err := f.srv.MintSandboxToken(ctx, r)
			if resp != nil {
				t.Fatalf("minted a token: %v", resp.Identity)
			}
			assertTokenRefused(t, err, c.code, c.reason, r)
		})
		seen[c.reason.String()] = true
	}
	for _, r := range tokenReasons {
		if !seen[r.String()] {
			t.Errorf("no test for %s", r)
		}
	}
}

func TestEnableTokensValidatesIssuer(t *testing.T) {
	f, k := tokenFixture(t)
	for _, bad := range []string{"", "http://issuer.test", "https://issuer.test/path"} {
		if err := f.srv.EnableTokens(bad, k); err == nil {
			t.Errorf("issuer %q accepted", bad)
		}
	}
}
