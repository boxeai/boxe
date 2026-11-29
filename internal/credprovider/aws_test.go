package credprovider

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	credproviderv1 "github.com/samueltorres/boxe/api/proto/boxe/credprovider/v1"
	identityv1 "github.com/samueltorres/boxe/api/proto/boxe/identity/v1"
	"github.com/samueltorres/boxe/internal/spiffeid"
)

const (
	roleARN   = "arn:aws:iam::000000000000:role/research-sandbox"
	directID  = "spiffe://boxe.local/ns/research/direct/build-7"
	directUID = "7307c1a2-5d0e-4b8e-9a51-0c8f2f6d1e01"
	tokenText = "eyJhbGciOiJSUzI1NiJ9.SANDBOX-TOKEN-SECRET.sig"
	stsSecret = "STS-SECRET-ACCESS-KEY-xyz"
	stsToken  = "STS-SESSION-TOKEN-abc"
	staticKey = "AKIASTATICKEY1"
	staticSec = "static-secret-value/+="
)

// fakeMinter is boxe-identity: it knows one live Sandbox per (namespace,
// name) and refuses everything else as the real service does.
type fakeMinter struct {
	mu      sync.Mutex
	live    map[string]*identityv1.SandboxIdentity // namespace/name -> identity
	calls   []*identityv1.MintSandboxTokenRequest
	failErr error // returned before anything else when set
	failN   int   // fail only the first failN calls (0: always)
}

func (m *fakeMinter) MintSandboxToken(_ context.Context, in *identityv1.MintSandboxTokenRequest, _ ...grpc.CallOption) (*identityv1.MintSandboxTokenResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, in)
	if m.failErr != nil && (m.failN == 0 || len(m.calls) <= m.failN) {
		return nil, m.failErr
	}
	id, ok := m.live[in.Namespace+"/"+in.SandboxName]
	if !ok {
		return nil, identityStatus(codes.NotFound, "SANDBOX_NOT_FOUND")
	}
	if id.SandboxUid != in.SandboxUid {
		return nil, identityStatus(codes.Aborted, "SANDBOX_UID_MISMATCH")
	}
	return &identityv1.MintSandboxTokenResponse{Token: tokenText + "." + in.SandboxUid, Identity: id, KeyId: "k1"}, nil
}

func (m *fakeMinter) n() int { m.mu.Lock(); defer m.mu.Unlock(); return len(m.calls) }

func (m *fakeMinter) set(ns, name, uid, spiffe string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.live == nil {
		m.live = map[string]*identityv1.SandboxIdentity{}
	}
	m.live[ns+"/"+name] = &identityv1.SandboxIdentity{SpiffeId: spiffe, Namespace: ns, SandboxName: name, SandboxUid: uid}
}

func identityStatus(code codes.Code, reason string) error {
	st, _ := status.New(code, "refused").WithDetails(&errdetails.ErrorInfo{Domain: IdentityErrorDomain, Reason: reason})
	return st.Err()
}

// fakeSTS issues distinct credentials per call, for the role it trusts, to
// subjects with the trusted prefix (as a trust policy's StringLike on sub).
type fakeSTS struct {
	mu       sync.Mutex
	now      func() time.Time
	lifetime time.Duration
	trusted  string
	err      error
	calls    []string // "role|session|token"
	n        atomic.Int64
	subject  string // overrides SubjectFromWebIdentityToken when set
	badKey   bool
}

func (f *fakeSTS) AssumeRoleWithWebIdentity(_ context.Context, role, session, token string) (*AssumeRoleResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, role+"|"+session+"|"+token)
	if f.err != nil {
		return nil, f.err
	}
	if role != roleARN {
		return nil, &STSError{HTTPStatus: 403, Code: "AccessDenied", Message: "Not authorized to perform sts:AssumeRoleWithWebIdentity"}
	}
	n := f.n.Add(1)
	key := fmt.Sprintf("ASIATEMP%04d", n)
	if f.badKey {
		key = "ASIA BAD"
	}
	return &AssumeRoleResult{
		Credentials:                 AWSCredentials{AccessKeyID: key, SecretAccessKey: stsSecret, SessionToken: stsToken, Expiration: f.now().Add(f.lifetime)},
		SubjectFromWebIdentityToken: f.subject,
		AssumedRoleARN:              "arn:aws:sts::000000000000:assumed-role/research-sandbox/" + session,
	}, nil
}

func (f *fakeSTS) count() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.calls) }

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) { c.mu.Lock(); defer c.mu.Unlock(); c.t = c.t.Add(d) }
func newClock() *clock               { return &clock{t: time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)} }
func peerCtx(ns, sa string) context.Context {
	return peerCtxID(spiffeid.MustComponent(td, ns, sa).URL())
}

func peerCtxID(u *url.URL) context.Context {
	leaf := &x509.Certificate{URIs: []*url.URL{u}}
	return peer.NewContext(context.Background(), &peer.Peer{AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}}})
}

type awsFixture struct {
	srv    *AWSServer
	client *fake.Clientset
	minter *fakeMinter
	sts    *fakeSTS
	clock  *clock
	logs   *syncBuffer
	gw     context.Context
}

func newAWSFixture(t *testing.T, objs ...runtime.Object) *awsFixture {
	t.Helper()
	c := newClock()
	f := &awsFixture{client: fake.NewClientset(objs...), minter: &fakeMinter{}, clock: c, logs: &syncBuffer{},
		sts: &fakeSTS{now: c.Now, lifetime: time.Hour, trusted: "spiffe://boxe.local/ns/research/"}}
	f.minter.set(team, "build-7", directUID, directID)
	f.minter.set(team, "coding-x1", "uid-coding-x1", alice) // Claimed by "alice"
	f.minter.set("other-team", "bob-box", "uid-bob", "spiffe://boxe.local/ns/other-team/direct/bob-box")
	var err error
	f.srv, err = NewAWSServer(td, installN, f.client, f.minter, f.sts, AWSConfig{Now: c.Now}, slog.New(slog.NewJSONHandler(f.logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	f.gw = peerCtx(installN, GatewayServiceAccount)
	return f
}

func roleReq(spiffe, name, uid, arn string) *credproviderv1.FetchAWSCredentialsRequest {
	return &credproviderv1.FetchAWSCredentialsRequest{
		SandboxSpiffeId: spiffe, SandboxName: name, SandboxUid: uid,
		Reference: &credproviderv1.CredentialReference{Kind: &credproviderv1.CredentialReference_AwsRole{
			AwsRole: &credproviderv1.AWSRoleReference{RoleArn: arn}}},
	}
}

func staticReq(spiffe, ns, name string) *credproviderv1.FetchAWSCredentialsRequest {
	return &credproviderv1.FetchAWSCredentialsRequest{
		SandboxSpiffeId: spiffe, SandboxName: "build-7", SandboxUid: directUID,
		Reference: &credproviderv1.CredentialReference{Kind: &credproviderv1.CredentialReference_AwsStaticKey{
			AwsStaticKey: &credproviderv1.AWSStaticKeyReference{Namespace: ns, Name: name}}},
	}
}

func assertAWSRefused(t *testing.T, err error, code codes.Code, reason credproviderv1.FailureReason) {
	t.Helper()
	st, ok := status.FromError(err)
	if !ok || st.Code() != code {
		t.Fatalf("got %v, want %s/%s", err, code, reason)
	}
	if len(st.Details()) != 1 {
		t.Fatalf("details %v", st.Details())
	}
	info, ok := st.Details()[0].(*errdetails.ErrorInfo)
	if !ok || info.Domain != ErrorDomain || info.Reason != reason.String() || Reason(err) != reason {
		t.Fatalf("details %v, want one ErrorInfo %s/%s", st.Details(), ErrorDomain, reason)
	}
	if _, has := info.Metadata["role_arn"]; len(info.Metadata) != 3 || !has {
		t.Fatalf("ErrorInfo metadata %v, want role_arn, namespace, name", info.Metadata)
	}
}

func TestAWSRoleServed(t *testing.T) {
	f := newAWSFixture(t)
	resp, err := f.srv.FetchAWSCredentials(f.gw, roleReq(directID, "build-7", directUID, roleARN))
	if err != nil {
		t.Fatal(err)
	}
	if resp.AccessKeyId != "ASIATEMP0001" || resp.SecretAccessKey != stsSecret || resp.SessionToken != stsToken ||
		!resp.ExpireTime.AsTime().Equal(f.clock.Now().Add(time.Hour)) {
		t.Fatalf("response not the STS credentials")
	}
	m := f.minter.calls[0]
	if m.Audience != "sts.amazonaws.com" || m.Namespace != team || m.SandboxName != "build-7" || m.SandboxUid != directUID || m.ExpirationSeconds != 600 {
		t.Fatalf("mint request %v", m)
	}
	if got := f.sts.calls[0]; got != roleARN+"|build-7|"+tokenText+"."+directUID {
		t.Fatalf("STS call %q: want the role, the Sandbox name as session name, the minted token", got)
	}
	// A Claimed Sandbox: the session name is the claim's name (the identity
	// name), not the warm pool's generated Sandbox name (decision D36).
	if _, err := f.srv.FetchAWSCredentials(f.gw, roleReq(alice, "coding-x1", "uid-coding-x1", roleARN)); err != nil {
		t.Fatal(err)
	}
	if got := f.sts.calls[1]; !strings.HasPrefix(got, roleARN+"|alice|") {
		t.Fatalf("STS call %q: want the claim name alice as the session name", got)
	}
}

func TestAWSCacheKeyAndRefresh(t *testing.T) {
	f := newAWSFixture(t)
	get := func(spiffe, name, uid, arn string) string {
		t.Helper()
		resp, err := f.srv.FetchAWSCredentials(f.gw, roleReq(spiffe, name, uid, arn))
		if err != nil {
			t.Fatal(err)
		}
		return resp.AccessKeyId
	}
	first := get(directID, "build-7", directUID, roleARN)
	if again := get(directID, "build-7", directUID, roleARN); again != first || f.sts.count() != 1 || f.minter.n() != 1 {
		t.Fatalf("second call not served from the cache: %s vs %s, %d STS calls", again, first, f.sts.count())
	}
	// Another Sandbox, same role: its own entry.
	if other := get(alice, "coding-x1", "uid-coding-x1", roleARN); other == first || f.sts.count() != 2 {
		t.Fatalf("another Sandbox shared the entry")
	}
	if f.srv.CacheLen() != 2 {
		t.Fatalf("cache has %d entries", f.srv.CacheLen())
	}
	// Still served from the cache with more than RefreshBefore (5m) left.
	f.clock.add(54 * time.Minute)
	if k := get(directID, "build-7", directUID, roleARN); k != first || f.sts.count() != 2 {
		t.Fatalf("refreshed too early")
	}
	// Within RefreshBefore of expiry: new credentials, before the old expire.
	f.clock.add(time.Minute + time.Second)
	refreshed := get(directID, "build-7", directUID, roleARN)
	if refreshed == first || f.sts.count() != 3 {
		t.Fatalf("not refreshed before expiry: %s, %d STS calls", refreshed, f.sts.count())
	}
	if k := get(directID, "build-7", directUID, roleARN); k != refreshed {
		t.Fatalf("refreshed credentials not cached")
	}
	// Sweep drops entries due for refresh (alice's).
	f.srv.Sweep()
	if f.srv.CacheLen() != 1 {
		t.Fatalf("cache has %d entries after sweep", f.srv.CacheLen())
	}
}

func TestAWSCredentialsTooShortAreNotCached(t *testing.T) {
	f := newAWSFixture(t)
	f.sts.lifetime = 4 * time.Minute // less than RefreshBefore
	for i := range 2 {
		if _, err := f.srv.FetchAWSCredentials(f.gw, roleReq(directID, "build-7", directUID, roleARN)); err != nil {
			t.Fatal(err)
		}
		if f.sts.count() != i+1 {
			t.Fatalf("served from the cache")
		}
	}
	f.sts.lifetime = 30 * time.Second // less than MinValidity: not served at all
	_, err := f.srv.FetchAWSCredentials(f.gw, roleReq(directID, "build-7", directUID, roleARN))
	assertAWSRefused(t, err, codes.Unavailable, credproviderv1.FailureReason_DEPENDENCY_UNAVAILABLE)
}

// A Sandbox deleted and re-created with the same name (same SPIFFE ID, new
// UID) gets new credentials, never its predecessor's.
func TestAWSRecreatedSandbox(t *testing.T) {
	f := newAWSFixture(t)
	old, err := f.srv.FetchAWSCredentials(f.gw, roleReq(directID, "build-7", directUID, roleARN))
	if err != nil {
		t.Fatal(err)
	}
	const newUID = "0a0a0a0a-new-uid"
	f.minter.set(team, "build-7", newUID, directID)
	fresh, err := f.srv.FetchAWSCredentials(f.gw, roleReq(directID, "build-7", newUID, roleARN))
	if err != nil {
		t.Fatal(err)
	}
	if fresh.AccessKeyId == old.AccessKeyId || f.sts.count() != 2 {
		t.Fatalf("re-created Sandbox got its predecessor's credentials")
	}
	if last := f.minter.calls[len(f.minter.calls)-1]; last.SandboxUid != newUID {
		t.Fatalf("token minted for UID %s", last.SandboxUid)
	}
	if !strings.HasSuffix(f.sts.calls[1], "."+newUID) {
		t.Fatalf("STS got the old Sandbox's token")
	}

	// A request naming the old UID once the cache entry is due: the identity
	// service refuses the stale UID, and every entry for it is dropped.
	f.clock.add(56 * time.Minute)
	_, err = f.srv.FetchAWSCredentials(f.gw, roleReq(directID, "build-7", directUID, roleARN))
	assertAWSRefused(t, err, codes.FailedPrecondition, credproviderv1.FailureReason_SANDBOX_NOT_ELIGIBLE)
	if HTTPStatus(err) != 403 {
		t.Fatalf("HTTPStatus %d", HTTPStatus(err))
	}
}

// The same UID under another SPIFFE ID (the claim changed) does not reuse
// the entry, and a token whose identity differs from the request's is
// discarded.
func TestAWSIdentityMismatch(t *testing.T) {
	f := newAWSFixture(t)
	if _, err := f.srv.FetchAWSCredentials(f.gw, roleReq(alice, "coding-x1", "uid-coding-x1", roleARN)); err != nil {
		t.Fatal(err)
	}
	// The gateway now presents the same Sandbox UID under another claim; the
	// identity service still names it alice: the entry is not reused, and
	// the token is refused.
	carol := "spiffe://boxe.local/ns/research/sandbox/carol"
	_, err := f.srv.FetchAWSCredentials(f.gw, roleReq(carol, "coding-x1", "uid-coding-x1", roleARN))
	assertAWSRefused(t, err, codes.PermissionDenied, credproviderv1.FailureReason_SANDBOX_MISMATCH)
	if f.sts.count() != 1 || f.srv.CacheLen() != 0 {
		t.Fatalf("STS calls %d, cache %d: the mismatching token was used or the old entry kept", f.sts.count(), f.srv.CacheLen())
	}
	// A Direct SPIFFE ID with another Sandbox name is refused before minting.
	n := f.minter.n()
	_, err = f.srv.FetchAWSCredentials(f.gw, roleReq(directID, "coding-x1", "uid-coding-x1", roleARN))
	assertAWSRefused(t, err, codes.PermissionDenied, credproviderv1.FailureReason_SANDBOX_MISMATCH)
	if f.minter.n() != n {
		t.Fatal("minted for a mismatching Direct name")
	}
	// STS reporting another subject.
	f.sts.subject = "spiffe://boxe.local/ns/research/direct/other"
	_, err = f.srv.FetchAWSCredentials(f.gw, roleReq(directID, "build-7", directUID, roleARN))
	assertAWSRefused(t, err, codes.PermissionDenied, credproviderv1.FailureReason_SANDBOX_MISMATCH)
	if f.srv.CacheLen() != 0 {
		t.Fatal("cached credentials for the wrong subject")
	}
}

func TestAWSChecks(t *testing.T) {
	f := newAWSFixture(t,
		secret(team, "s3-keys", true, map[string]string{StaticAccessKeyIDKey: staticKey, StaticSecretAccessKeyKey: staticSec}))
	long := strings.Repeat("a", 65)
	f.minter.set(team, long, "uid-long", "spiffe://boxe.local/ns/research/direct/"+long)
	secretKeyRef := &credproviderv1.FetchAWSCredentialsRequest{SandboxSpiffeId: directID, SandboxName: "build-7", SandboxUid: directUID,
		Reference: &credproviderv1.CredentialReference{Kind: &credproviderv1.CredentialReference_SecretKey{
			SecretKey: &credproviderv1.SecretKeyReference{Namespace: team, Name: "s3-keys", Key: StaticAccessKeyIDKey}}}}
	for name, c := range map[string]struct {
		ctx    context.Context
		req    *credproviderv1.FetchAWSCredentialsRequest
		code   codes.Code
		reason credproviderv1.FailureReason
	}{
		"no peer":                {context.Background(), roleReq(directID, "build-7", directUID, roleARN), codes.Unauthenticated, credproviderv1.FailureReason_CALLER_NOT_EGRESS_GATEWAY},
		"another component":      {peerCtx(installN, "boxe-node"), roleReq(directID, "build-7", directUID, roleARN), codes.Unauthenticated, credproviderv1.FailureReason_CALLER_NOT_EGRESS_GATEWAY},
		"the aws provider":       {peerCtx(installN, AWSServiceAccount), roleReq(directID, "build-7", directUID, roleARN), codes.Unauthenticated, credproviderv1.FailureReason_CALLER_NOT_EGRESS_GATEWAY},
		"egress elsewhere":       {peerCtx("team", GatewayServiceAccount), roleReq(directID, "build-7", directUID, roleARN), codes.Unauthenticated, credproviderv1.FailureReason_CALLER_NOT_EGRESS_GATEWAY},
		"gateway, other domain":  {peerCtxID(spiffeid.MustComponent("other.td", installN, GatewayServiceAccount).URL()), roleReq(directID, "build-7", directUID, roleARN), codes.Unauthenticated, credproviderv1.FailureReason_CALLER_NOT_EGRESS_GATEWAY},
		"bad caller, bad req":    {peerCtx(team, "intruder"), &credproviderv1.FetchAWSCredentialsRequest{}, codes.Unauthenticated, credproviderv1.FailureReason_CALLER_NOT_EGRESS_GATEWAY},
		"no reference":           {f.gw, &credproviderv1.FetchAWSCredentialsRequest{SandboxSpiffeId: directID}, codes.InvalidArgument, credproviderv1.FailureReason_REQUEST_INVALID},
		"empty reference":        {f.gw, &credproviderv1.FetchAWSCredentialsRequest{SandboxSpiffeId: directID, Reference: &credproviderv1.CredentialReference{}}, codes.InvalidArgument, credproviderv1.FailureReason_REQUEST_INVALID},
		"secret_key kind":        {f.gw, secretKeyRef, codes.InvalidArgument, credproviderv1.FailureReason_REFERENCE_UNSUPPORTED},
		"not a role ARN":         {f.gw, roleReq(directID, "build-7", directUID, "arn:aws:iam::000000000000:user/bob"), codes.InvalidArgument, credproviderv1.FailureReason_REQUEST_INVALID},
		"ARN short account":      {f.gw, roleReq(directID, "build-7", directUID, "arn:aws:iam::0000:role/r"), codes.InvalidArgument, credproviderv1.FailureReason_REQUEST_INVALID},
		"ARN role name too long": {f.gw, roleReq(directID, "build-7", directUID, "arn:aws:iam::000000000000:role/"+long), codes.InvalidArgument, credproviderv1.FailureReason_REQUEST_INVALID},
		"empty ARN":              {f.gw, roleReq(directID, "build-7", directUID, ""), codes.InvalidArgument, credproviderv1.FailureReason_REQUEST_INVALID},
		"static bad namespace":   {f.gw, staticReq(directID, "Research", "s3-keys"), codes.InvalidArgument, credproviderv1.FailureReason_REQUEST_INVALID},
		"static bad name":        {f.gw, staticReq(directID, team, "S3_keys"), codes.InvalidArgument, credproviderv1.FailureReason_REQUEST_INVALID},
		"component SPIFFE ID":    {f.gw, roleReq("spiffe://boxe.local/ns/boxe-system/sa/boxe-egress", "build-7", directUID, roleARN), codes.InvalidArgument, credproviderv1.FailureReason_SANDBOX_ID_INVALID},
		"other trust domain":     {f.gw, roleReq("spiffe://evil.td/ns/research/direct/build-7", "build-7", directUID, roleARN), codes.InvalidArgument, credproviderv1.FailureReason_SANDBOX_ID_INVALID},
		"no sandbox name":        {f.gw, roleReq(directID, "", directUID, roleARN), codes.InvalidArgument, credproviderv1.FailureReason_SANDBOX_ID_INVALID},
		"bad sandbox UID":        {f.gw, roleReq(directID, "build-7", "uid with space", roleARN), codes.InvalidArgument, credproviderv1.FailureReason_SANDBOX_ID_INVALID},
		"no sandbox UID":         {f.gw, roleReq(directID, "build-7", "", roleARN), codes.InvalidArgument, credproviderv1.FailureReason_SANDBOX_ID_INVALID},
		"session name too long":  {f.gw, roleReq("spiffe://boxe.local/ns/research/direct/"+long, long, "uid-long", roleARN), codes.FailedPrecondition, credproviderv1.FailureReason_SESSION_NAME_INVALID},
		"role trust refuses":     {f.gw, roleReq(directID, "build-7", directUID, "arn:aws:iam::000000000000:role/other-team"), codes.PermissionDenied, credproviderv1.FailureReason_ROLE_DENIED},
		"Sandbox not live":       {f.gw, roleReq("spiffe://boxe.local/ns/research/direct/gone", "gone", "uid-gone", roleARN), codes.FailedPrecondition, credproviderv1.FailureReason_SANDBOX_NOT_ELIGIBLE},
	} {
		t.Run(name, func(t *testing.T) {
			mints, sts, reads := f.minter.n(), f.sts.count(), secretReads(f.client)
			_, err := f.srv.FetchAWSCredentials(c.ctx, c.req)
			assertAWSRefused(t, err, c.code, c.reason)
			// Nothing is minted, exchanged or read before the checks that
			// precede those steps pass.
			if c.reason != credproviderv1.FailureReason_ROLE_DENIED && c.reason != credproviderv1.FailureReason_SANDBOX_NOT_ELIGIBLE {
				if f.minter.n() != mints || f.sts.count() != sts || secretReads(f.client) != reads {
					t.Fatalf("minted, called STS or read a Secret before refusing")
				}
			}
		})
	}
	// FetchCredential is refused on the aws provider, caller first.
	_, err := f.srv.FetchCredential(peerCtx(team, "intruder"), req(alice, team, "s3-keys", StaticAccessKeyIDKey))
	assertRefused(t, err, codes.Unauthenticated, credproviderv1.FailureReason_CALLER_NOT_EGRESS_GATEWAY)
	_, err = f.srv.FetchCredential(f.gw, req(alice, team, "s3-keys", StaticAccessKeyIDKey))
	assertRefused(t, err, codes.InvalidArgument, credproviderv1.FailureReason_REFERENCE_UNSUPPORTED)
	if secretReads(f.client) != 0 {
		t.Fatal("FetchCredential read a Secret")
	}
	// HTTP mapping: caller refusal is a deployment fault.
	_, err = f.srv.FetchAWSCredentials(peerCtx(installN, "boxe-node"), roleReq(directID, "build-7", directUID, roleARN))
	if HTTPStatus(err) != 503 {
		t.Fatalf("HTTPStatus %d", HTTPStatus(err))
	}
}

// The k8s provider refuses FetchAWSCredentials, caller first.
func TestK8sRefusesAWS(t *testing.T) {
	srv, err := NewK8sServer(td, installN, fake.NewClientset(), slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	_, err = srv.FetchAWSCredentials(peerCtx(team, "intruder"), roleReq(directID, "build-7", directUID, roleARN))
	assertAWSRefused(t, err, codes.Unauthenticated, credproviderv1.FailureReason_CALLER_NOT_EGRESS_GATEWAY)
	_, err = srv.FetchAWSCredentials(peerCtx(installN, GatewayServiceAccount), roleReq(directID, "build-7", directUID, roleARN))
	assertAWSRefused(t, err, codes.InvalidArgument, credproviderv1.FailureReason_REFERENCE_UNSUPPORTED)
}

func TestAWSStatic(t *testing.T) {
	f := newAWSFixture(t,
		secret(team, "s3-keys", true, map[string]string{StaticAccessKeyIDKey: staticKey, StaticSecretAccessKeyKey: staticSec}),
		secret(team, "not-offered", false, map[string]string{StaticAccessKeyIDKey: staticKey, StaticSecretAccessKeyKey: staticSec}),
		secret(team, "no-secret", true, map[string]string{StaticAccessKeyIDKey: staticKey}),
		secret(team, "no-id", true, map[string]string{StaticAccessKeyIDKey + "x": staticKey, StaticSecretAccessKeyKey: staticSec}),
		secret(team, "newline", true, map[string]string{StaticAccessKeyIDKey: staticKey, StaticSecretAccessKeyKey: staticSec + "\n"}),
		secret(team, "empty", true, map[string]string{StaticAccessKeyIDKey: staticKey, StaticSecretAccessKeyKey: ""}),
		secret(team, "bad-id", true, map[string]string{StaticAccessKeyIDKey: "AKIA/x", StaticSecretAccessKeyKey: staticSec}),
		secret("other-team", "s3-keys", true, map[string]string{StaticAccessKeyIDKey: "AKIAOTHER", StaticSecretAccessKeyKey: "other"}),
	)
	resp, err := f.srv.FetchAWSCredentials(f.gw, staticReq(directID, team, "s3-keys"))
	if err != nil {
		t.Fatal(err)
	}
	if resp.AccessKeyId != staticKey || resp.SecretAccessKey != staticSec || resp.SessionToken != "" || resp.ExpireTime != nil {
		t.Fatal("static response")
	}
	// Read afresh: a rotated Secret is served on the next call.
	sec, _ := f.client.CoreV1().Secrets(team).Get(context.Background(), "s3-keys", metav1.GetOptions{})
	sec.Data[StaticSecretAccessKeyKey] = []byte("rotated-secret")
	if _, err := f.client.CoreV1().Secrets(team).Update(context.Background(), sec, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	resp, err = f.srv.FetchAWSCredentials(f.gw, staticReq(alice, team, "s3-keys"))
	if err != nil || resp.SecretAccessKey != "rotated-secret" {
		t.Fatalf("rotated Secret not served: %v", err)
	}
	if f.minter.n() != 0 || f.sts.count() != 0 {
		t.Fatal("static mode minted a token or called STS")
	}
	for name, c := range map[string]struct {
		req    *credproviderv1.FetchAWSCredentialsRequest
		code   codes.Code
		reason credproviderv1.FailureReason
	}{
		"other namespace's Secret": {staticReq(directID, "other-team", "s3-keys"), codes.PermissionDenied, credproviderv1.FailureReason_NAMESPACE_MISMATCH},
		"other Sandbox's Secret":   {staticReq("spiffe://boxe.local/ns/other-team/direct/bob-box", team, "s3-keys"), codes.PermissionDenied, credproviderv1.FailureReason_NAMESPACE_MISMATCH},
		"missing Secret":           {staticReq(directID, team, "nope"), codes.NotFound, credproviderv1.FailureReason_SECRET_NOT_FOUND},
		"unlabelled Secret":        {staticReq(directID, team, "not-offered"), codes.PermissionDenied, credproviderv1.FailureReason_SECRET_NOT_ENABLED},
		"no secret key":            {staticReq(directID, team, "no-secret"), codes.NotFound, credproviderv1.FailureReason_KEY_NOT_FOUND},
		"no access key ID":         {staticReq(directID, team, "no-id"), codes.NotFound, credproviderv1.FailureReason_KEY_NOT_FOUND},
		"trailing newline":         {staticReq(directID, team, "newline"), codes.FailedPrecondition, credproviderv1.FailureReason_VALUE_INVALID},
		"empty value":              {staticReq(directID, team, "empty"), codes.FailedPrecondition, credproviderv1.FailureReason_VALUE_EMPTY},
		"bad access key ID":        {staticReq(directID, team, "bad-id"), codes.FailedPrecondition, credproviderv1.FailureReason_VALUE_INVALID},
	} {
		t.Run(name, func(t *testing.T) {
			reads := secretReads(f.client)
			_, err := f.srv.FetchAWSCredentials(f.gw, c.req)
			assertAWSRefused(t, err, c.code, c.reason)
			if c.reason == credproviderv1.FailureReason_NAMESPACE_MISMATCH && secretReads(f.client) != reads {
				t.Fatal("read a Secret across the Team boundary")
			}
			if HTTPStatus(err) != 403 {
				t.Fatalf("HTTPStatus %d", HTTPStatus(err))
			}
		})
	}
	f.client.PrependReactor("get", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, errors.New("connection refused")
	})
	_, err = f.srv.FetchAWSCredentials(f.gw, staticReq(directID, team, "s3-keys"))
	assertAWSRefused(t, err, codes.Unavailable, credproviderv1.FailureReason_DEPENDENCY_UNAVAILABLE)
}

func TestAWSDependencyFailures(t *testing.T) {
	for name, c := range map[string]struct {
		mintErr error
		failN   int
		stsErr  error
		badKey  bool
		code    codes.Code
		reason  credproviderv1.FailureReason
		mints   int
	}{
		"identity unavailable, retried then denied": {mintErr: status.Error(codes.Unavailable, "down"), code: codes.Unavailable, reason: credproviderv1.FailureReason_DEPENDENCY_UNAVAILABLE, mints: 3},
		"provider not a minter":                     {mintErr: identityStatus(codes.PermissionDenied, "CALLER_NOT_TOKEN_MINTER"), code: codes.Unavailable, reason: credproviderv1.FailureReason_DEPENDENCY_UNAVAILABLE, mints: 1},
		"identity internal":                         {mintErr: identityStatus(codes.Internal, "SIGNING_FAILED"), code: codes.Unavailable, reason: credproviderv1.FailureReason_DEPENDENCY_UNAVAILABLE, mints: 1},
		"identity deadline":                         {mintErr: status.Error(codes.DeadlineExceeded, "slow"), code: codes.DeadlineExceeded, reason: credproviderv1.FailureReason_DEPENDENCY_TIMEOUT, mints: 1},
		"pod not running":                           {mintErr: identityStatus(codes.FailedPrecondition, "POD_NOT_RUNNING"), code: codes.FailedPrecondition, reason: credproviderv1.FailureReason_SANDBOX_NOT_ELIGIBLE, mints: 1},
		"not claimed":                               {mintErr: identityStatus(codes.FailedPrecondition, "SANDBOX_NOT_CLAIMED"), code: codes.FailedPrecondition, reason: credproviderv1.FailureReason_SANDBOX_NOT_ELIGIBLE, mints: 1},
		"STS throttled":                             {stsErr: &STSError{HTTPStatus: 400, Code: "Throttling"}, code: codes.Unavailable, reason: credproviderv1.FailureReason_DEPENDENCY_UNAVAILABLE, mints: 1},
		"IdP unreachable from STS":                  {stsErr: &STSError{HTTPStatus: 400, Code: "IDPCommunicationError"}, code: codes.Unavailable, reason: credproviderv1.FailureReason_DEPENDENCY_UNAVAILABLE, mints: 1},
		"STS 500":                                   {stsErr: &STSError{HTTPStatus: 500, Code: "InternalFailure"}, code: codes.Unavailable, reason: credproviderv1.FailureReason_DEPENDENCY_UNAVAILABLE, mints: 1},
		"token rejected":                            {stsErr: &STSError{HTTPStatus: 400, Code: "InvalidIdentityToken"}, code: codes.PermissionDenied, reason: credproviderv1.FailureReason_ROLE_DENIED, mints: 1},
		"STS unreachable":                           {stsErr: errors.New("dial tcp: connection refused"), code: codes.Unavailable, reason: credproviderv1.FailureReason_DEPENDENCY_UNAVAILABLE, mints: 1},
		"STS timeout":                               {stsErr: fmt.Errorf("calling STS: %w", context.DeadlineExceeded), code: codes.DeadlineExceeded, reason: credproviderv1.FailureReason_DEPENDENCY_TIMEOUT, mints: 1},
		"malformed credentials":                     {badKey: true, code: codes.Unavailable, reason: credproviderv1.FailureReason_DEPENDENCY_UNAVAILABLE, mints: 1},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAWSFixture(t)
			f.minter.failErr, f.minter.failN, f.sts.err, f.sts.badKey = c.mintErr, c.failN, c.stsErr, c.badKey
			_, err := f.srv.FetchAWSCredentials(f.gw, roleReq(directID, "build-7", directUID, roleARN))
			assertAWSRefused(t, err, c.code, c.reason)
			if f.minter.n() != c.mints {
				t.Fatalf("%d mint calls, want %d", f.minter.n(), c.mints)
			}
			// A refusal is never cached: the next call asks again.
			if f.srv.CacheLen() != 0 {
				t.Fatal("refusal cached")
			}
			f.minter.failErr, f.sts.err, f.sts.badKey = nil, nil, false
			if _, err := f.srv.FetchAWSCredentials(f.gw, roleReq(directID, "build-7", directUID, roleARN)); err != nil {
				t.Fatalf("not asked again after the refusal: %v", err)
			}
		})
	}
	// UNAVAILABLE once, then success within the same call.
	f := newAWSFixture(t)
	f.minter.failErr, f.minter.failN = status.Error(codes.Unavailable, "down"), 1
	if _, err := f.srv.FetchAWSCredentials(f.gw, roleReq(directID, "build-7", directUID, roleARN)); err != nil || f.minter.n() != 2 {
		t.Fatalf("not retried: %v, %d mints", err, f.minter.n())
	}
}

// Concurrent calls for one Sandbox and role share one STS call.
func TestAWSSingleFlight(t *testing.T) {
	f := newAWSFixture(t)
	var wg sync.WaitGroup
	keys := make([]string, 16)
	for i := range keys {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := f.srv.FetchAWSCredentials(f.gw, roleReq(directID, "build-7", directUID, roleARN))
			if err == nil {
				keys[i] = resp.AccessKeyId
			}
		}()
	}
	wg.Wait()
	for _, k := range keys {
		if k != keys[0] || k == "" {
			t.Fatalf("keys %v", keys)
		}
	}
	if f.sts.count() != 1 {
		t.Fatalf("%d STS calls for one Sandbox and role", f.sts.count())
	}
}

// Neither the logs nor any error carry a credential or the Sandbox Token,
// and no way of printing AWSCredentials shows its fields.
func TestAWSRedaction(t *testing.T) {
	f := newAWSFixture(t,
		secret(team, "s3-keys", true, map[string]string{StaticAccessKeyIDKey: staticKey, StaticSecretAccessKeyKey: staticSec}),
		secret(team, "newline", true, map[string]string{StaticAccessKeyIDKey: staticKey, StaticSecretAccessKeyKey: staticSec + "\n"}))
	var errs []string
	call := func(r *credproviderv1.FetchAWSCredentialsRequest) {
		if _, err := f.srv.FetchAWSCredentials(f.gw, r); err != nil {
			errs = append(errs, err.Error(), fmt.Sprintf("%+v", status.Convert(err).Proto()))
		}
	}
	call(roleReq(directID, "build-7", directUID, roleARN))
	call(roleReq(directID, "build-7", directUID, roleARN)) // cache hit
	call(staticReq(directID, team, "s3-keys"))
	call(staticReq(directID, team, "newline"))
	f.sts.subject = "spiffe://boxe.local/ns/research/direct/other"
	f.clock.add(2 * time.Hour)
	call(roleReq(directID, "build-7", directUID, roleARN))
	f.sts.subject, f.sts.err = "", &STSError{HTTPStatus: 403, Code: "AccessDenied", Message: "denied"}
	call(roleReq(directID, "build-7", directUID, roleARN))
	all := f.logs.String() + strings.Join(errs, "\n")
	for _, s := range []string{stsSecret, stsToken, "ASIATEMP", tokenText, staticKey, staticSec, "rotated"} {
		if strings.Contains(all, s) {
			t.Errorf("log or error contains %q:\n%s", s, all)
		}
	}
	if !strings.Contains(f.logs.String(), `"source":"cache"`) || !strings.Contains(f.logs.String(), `"reason":"ROLE_DENIED"`) {
		t.Errorf("log lacks the decisions:\n%s", f.logs.String())
	}

	c := AWSCredentials{AccessKeyID: "AKIAPRINT", SecretAccessKey: stsSecret, SessionToken: stsToken, Expiration: time.Now()}
	var buf bytes.Buffer
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("x", "creds", c, "ptr", &c)
	slog.New(slog.NewTextHandler(&buf, nil)).Info("x", "creds", c)
	j, _ := json.Marshal(map[string]any{"c": c})
	out := buf.String() + string(j) + fmt.Sprintf("%v %+v %#v %s %q %v", c, c, c, c, c, &c) + fmt.Sprint(c) +
		fmt.Errorf("wrap: %v", c).Error()
	for _, s := range []string{"AKIAPRINT", stsSecret, stsToken} {
		if strings.Contains(out, s) {
			t.Errorf("formatted credentials contain %q: %s", s, out)
		}
	}
	// The response's fields are marked debug_redact; protobuf's text and
	// JSON encoders still print them, which is why the contract forbids
	// logging a response at all. This pins the annotation.
	resp := &credproviderv1.FetchAWSCredentialsResponse{SecretAccessKey: stsSecret}
	fd := resp.ProtoReflect().Descriptor().Fields()
	for _, n := range []string{"access_key_id", "secret_access_key", "session_token"} {
		if opts, ok := fd.ByName(protoreflect.Name(n)).Options().(*descriptorpb.FieldOptions); !ok || !opts.GetDebugRedact() {
			t.Errorf("%s is not debug_redact", n)
		}
	}
}

// TestAWSDecisionsD36D37 pins two rulings: the STS session name is the
// identity name, so a Claimed Sandbox with a short generated name but an
// over-long claim name is refused (D36); a static access key ID may contain
// '_' and '-', as S3-compatible stores issue them (D37).
func TestAWSDecisionsD36D37(t *testing.T) {
	long := strings.Repeat("c", 70)
	f := newAWSFixture(t,
		secret(team, "s3-underscore", true, map[string]string{StaticAccessKeyIDKey: "tid_AKIA-store_1", StaticSecretAccessKeyKey: staticSec}))
	claimed := "spiffe://boxe.local/ns/" + team + "/sandbox/" + long
	f.minter.set(team, "coding-x9", "uid-coding-x9", claimed)
	_, err := f.srv.FetchAWSCredentials(f.gw, roleReq(claimed, "coding-x9", "uid-coding-x9", roleARN))
	assertAWSRefused(t, err, codes.FailedPrecondition, credproviderv1.FailureReason_SESSION_NAME_INVALID)
	resp, err := f.srv.FetchAWSCredentials(f.gw, staticReq(directID, team, "s3-underscore"))
	if err != nil || resp.AccessKeyId != "tid_AKIA-store_1" {
		t.Fatalf("static key ID with '_' and '-': %v, %v", resp, err)
	}
}
