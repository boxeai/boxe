package identity

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"maps"
	"math/big"
	"net"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	k8sfake "k8s.io/client-go/kubernetes/fake"
	metadatafake "k8s.io/client-go/metadata/fake"
	k8stesting "k8s.io/client-go/testing"
	"k8s.io/utils/ptr"

	identityv1 "github.com/boxeai/boxe/api/proto/boxe/identity/v1"
	"github.com/boxeai/boxe/internal/boxex509"
	"github.com/boxeai/boxe/internal/localca"
	"github.com/boxeai/boxe/internal/sandboxbinding"
	"github.com/boxeai/boxe/internal/sandboxcert"
)

const (
	td       = "boxe.local"
	installN = "boxe-system"
	ns       = "research"
	myNode   = "boxe-worker"
	podName  = "coding-dcxp8"
	podUID   = "7d32a9b4-1f6c-4e2a-8b3d-2a6c9e0f4b12"
	sbxUID   = "7307c1a2-5d0e-4b8e-9a51-0c8f2f6d1e01"
	claimNm  = "alice-1"
	claimUID = "c1a1e5f0-3b7d-4c2e-9f8a-5d6b7c8d9e03"
	second   = "build-7" // a second claimed Sandbox, whose claim has its name
)

var yes = true

type staticCA struct{ p *localca.CA }

func (s staticCA) Current() *localca.CA { return s.p }

func newCA(t *testing.T, kt localca.KeyType, validity time.Duration) *localca.CA {
	t.Helper()
	ca, err := localca.GenerateCA("sandbox-test", kt, validity)
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

// claimedPod is a running, claimed Sandbox pod on myNode.
func claimedPod(mutate ...func(*corev1.Pod)) *corev1.Pod {
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns, Name: podName, UID: podUID,
			Labels:      map[string]string{sandboxbinding.LabelClaimUID: claimUID, "boxe.dev/profile": "coding"},
			Annotations: map[string]string{sandboxbinding.AnnotationClaimName: claimNm},
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "agents.x-k8s.io/v1beta1", Kind: "Sandbox", Name: podName, UID: sbxUID, Controller: &yes,
			}},
		},
		Spec:   corev1.PodSpec{NodeName: myNode, RuntimeClassName: ptr.To("kata-qemu")},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.244.1.7"},
	}
	for _, m := range mutate {
		m(p)
	}
	return p
}

// secondPod is a pending pod of Sandbox second, claimed by claim second,
// under another allowed RuntimeClass.
func secondPod() *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns, Name: second, UID: "4e1f2a3b-5c6d-4e7f-8a9b-0c1d2e3f4a05",
			Labels:      map[string]string{sandboxbinding.LabelClaimUID: secondClaimUID},
			Annotations: map[string]string{sandboxbinding.AnnotationClaimName: second},
			OwnerReferences: []metav1.OwnerReference{{
				APIVersion: "agents.x-k8s.io/v1beta1", Kind: "Sandbox", Name: second, UID: "0b5e7c3a-9d2f-4a1b-8c6e-3f4a5b6c7d08", Controller: &yes,
			}},
		},
		Spec:   corev1.PodSpec{NodeName: myNode, RuntimeClassName: ptr.To("kata-clh")},
		Status: corev1.PodStatus{Phase: corev1.PodPending},
	}
}

func sandbox(name, uid string, owners ...metav1.OwnerReference) *metav1.PartialObjectMetadata {
	return &metav1.PartialObjectMetadata{
		TypeMeta:   metav1.TypeMeta{APIVersion: "agents.x-k8s.io/v1beta1", Kind: "Sandbox"},
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, UID: types.UID(uid), OwnerReferences: owners},
	}
}

var (
	secondClaimUID = "5a0b1c2d-3e4f-4a5b-8c6d-7e8f9a0b1c2d"
	secondOwner    = metav1.OwnerReference{APIVersion: "extensions.agents.x-k8s.io/v1beta1", Kind: "SandboxClaim", Name: second, UID: types.UID(secondClaimUID), Controller: &yes}
	claimOwner     = metav1.OwnerReference{APIVersion: "extensions.agents.x-k8s.io/v1beta1", Kind: "SandboxClaim", Name: claimNm, UID: claimUID, Controller: &yes}
	poolOwner      = metav1.OwnerReference{APIVersion: "extensions.agents.x-k8s.io/v1beta1", Kind: "SandboxWarmPool", Name: "coding", UID: "pool-uid", Controller: &yes}
)

func sandboxScheme() *runtime.Scheme {
	s := metadatafake.NewTestScheme()
	s.AddKnownTypeWithName(SandboxGVR.GroupVersion().WithKind("Sandbox"), &metav1.PartialObjectMetadata{})
	s.AddKnownTypeWithName(SandboxGVR.GroupVersion().WithKind("SandboxList"), &metav1.PartialObjectMetadataList{})
	return s
}

type fixture struct {
	srv  *Server
	pods *k8sfake.Clientset
	sbx  *metadatafake.FakeMetadataClient
	ca   *localca.CA
	now  time.Time
}

func newFixture(t *testing.T, pods []runtime.Object, sandboxes []runtime.Object) *fixture {
	t.Helper()
	f := &fixture{
		pods: k8sfake.NewClientset(pods...),
		sbx:  metadatafake.NewSimpleMetadataClient(sandboxScheme()),
		ca:   newCA(t, localca.KeyTypeECDSAP256, 24*time.Hour),
		now:  time.Now().UTC(),
	}
	srv, err := NewServer(td, installN, f.pods, f.sbx, staticCA{f.ca}, []string{"kata-qemu", "kata-clh"})
	if err != nil {
		t.Fatal(err)
	}
	srv.now = func() time.Time { return f.now }
	f.srv = srv
	// The tracker's Add guesses the resource wrongly for metadata-only
	// objects; Create takes it explicitly.
	for _, o := range sandboxes {
		if err := f.sbx.Tracker().Create(SandboxGVR, o, ns); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func defaultFixture(t *testing.T) *fixture {
	return newFixture(t,
		[]runtime.Object{claimedPod(), secondPod()},
		[]runtime.Object{sandbox(podName, sbxUID, claimOwner), sandbox(second, "0b5e7c3a-9d2f-4a1b-8c6e-3f4a5b6c7d08", secondOwner)})
}

// callerCert returns a component certificate for SPIFFE ID uri with the pod
// identity extension pid (none if nil). Chain verification is the TLS layer's
// job and is tested in TestOverMTLS; here only the leaf matters.
func callerCert(t *testing.T, uris []string, pid *boxex509.ComponentPodIdentity) *x509.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	for _, u := range uris {
		pu, err := url.Parse(u)
		if err != nil {
			t.Fatal(err)
		}
		tmpl.URIs = append(tmpl.URIs, pu)
	}
	if pid != nil {
		der, err := asn1.Marshal(*pid)
		if err != nil {
			t.Fatal(err)
		}
		tmpl.ExtraExtensions = []pkix.Extension{{Id: boxex509.OIDComponentPodIdentity, Value: der}}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

const nodeID = "spiffe://boxe.local/ns/boxe-system/sa/boxe-node"

func nodePID(node string) *boxex509.ComponentPodIdentity {
	return &boxex509.ComponentPodIdentity{
		Version: 1, Namespace: installN, ServiceAccountName: "boxe-node", ServiceAccountUID: "sa-uid",
		PodName: "boxe-node-x", PodUID: "agent-pod-uid", NodeName: node, NodeUID: "node-uid",
	}
}

func asCaller(c *x509.Certificate) context.Context {
	return peer.NewContext(context.Background(), &peer.Peer{
		Addr:     &net.TCPAddr{IP: net.IPv4(172, 18, 0, 2), Port: 40000},
		AuthInfo: credentials.TLSInfo{State: tls.ConnectionState{PeerCertificates: []*x509.Certificate{c}}},
	})
}

func nodeCtx(t *testing.T) context.Context {
	return asCaller(callerCert(t, []string{nodeID}, nodePID(myNode)))
}

func csrFor(t *testing.T, key crypto.Signer, tmpl *x509.CertificateRequest) []byte {
	t.Helper()
	if tmpl == nil {
		tmpl = &x509.CertificateRequest{}
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func p256(t *testing.T) *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func request(t *testing.T, mutate ...func(*identityv1.MintSandboxCertificateRequest)) *identityv1.MintSandboxCertificateRequest {
	r := &identityv1.MintSandboxCertificateRequest{
		PodNamespace: ns, PodName: podName, PodUid: podUID,
		CertificateSigningRequest: csrFor(t, p256(t), nil),
	}
	for _, m := range mutate {
		m(r)
	}
	return r
}

// assertRefused checks the contract's error shape: the code, exactly one
// ErrorInfo with the domain, the reason, and metadata of exactly the
// request's pod namespace and name.
func assertRefused(t *testing.T, err error, code codes.Code, reason identityv1.FailureReason, req *identityv1.MintSandboxCertificateRequest) {
	t.Helper()
	st, ok := status.FromError(err)
	if !ok || err == nil {
		t.Fatalf("not a status: %v", err)
	}
	if st.Code() != code {
		t.Fatalf("code = %s (%s), want %s", st.Code(), st.Message(), code)
	}
	if len(st.Details()) != 1 {
		t.Fatalf("details = %v, want exactly one ErrorInfo", st.Details())
	}
	info, ok := st.Details()[0].(*errdetails.ErrorInfo)
	if !ok {
		t.Fatalf("detail is %T", st.Details()[0])
	}
	if info.Domain != ErrorDomain || info.Reason != reason.String() {
		t.Fatalf("ErrorInfo %s/%s, want %s/%s", info.Domain, info.Reason, ErrorDomain, reason)
	}
	want := map[string]string{"pod_namespace": req.GetPodNamespace(), "pod_name": req.GetPodName()}
	if !maps.Equal(info.Metadata, want) {
		t.Fatalf("metadata = %v, want %v", info.Metadata, want)
	}
	for _, secret := range []string{myNode, "boxe-worker2", podUID, sbxUID} {
		if strings.Contains(st.Message(), secret) {
			t.Fatalf("message %q leaks %q", st.Message(), secret)
		}
	}
}

func TestIssueClaimed(t *testing.T) {
	f := defaultFixture(t)
	key := p256(t)
	// Everything but the key in the CSR must be ignored.
	csr := csrFor(t, key, &x509.CertificateRequest{
		Subject:        pkix.Name{CommonName: "admin", Organization: []string{"system:masters"}},
		DNSNames:       []string{"evil.example"},
		EmailAddresses: []string{"a@evil.example"},
		IPAddresses:    []net.IP{net.IPv4(1, 2, 3, 4)},
		URIs:           []*url.URL{{Scheme: "spiffe", Host: td, Path: "/ns/boxe-system/sa/boxe-egress"}},
		ExtraExtensions: []pkix.Extension{
			{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Critical: true, Value: []byte{0x30, 0x03, 0x01, 0x01, 0xff}}, // CA:TRUE
			{Id: boxex509.OIDSandboxIdentity, Value: []byte{0x30, 0x00}},
		},
	})
	req := request(t, func(r *identityv1.MintSandboxCertificateRequest) { r.CertificateSigningRequest = csr })
	resp, err := f.srv.MintSandboxCertificate(nodeCtx(t), req)
	if err != nil {
		t.Fatal(err)
	}
	leaf := checkProfile(t, f, resp, &key.PublicKey)
	want := sandboxcert.Identity{Version: 1, Namespace: ns, SandboxName: podName, SandboxUID: sbxUID, PodUID: podUID, ClaimName: claimNm, ClaimUID: claimUID}
	got, _ := sandboxcert.FromCertificate(leaf)
	if got != want {
		t.Fatalf("extension %+v, want %+v", got, want)
	}
	wantID := &identityv1.SandboxIdentity{
		SpiffeId: "spiffe://boxe.local/ns/research/sandbox/alice-1", Namespace: ns, SandboxName: podName,
		SandboxUid: sbxUID, PodUid: podUID, ClaimName: claimNm, ClaimUid: claimUID,
	}
	if resp.Identity.String() != wantID.String() {
		t.Fatalf("identity %v, want %v", resp.Identity, wantID)
	}

	// The reads were direct GETs of exactly the pod and its Sandbox.
	var verbs []string
	for _, a := range append(f.pods.Actions(), f.sbx.Actions()...) {
		verbs = append(verbs, a.GetVerb()+" "+a.GetResource().Resource)
	}
	if !slices.Equal(verbs, []string{"get pods", "get sandboxes"}) {
		t.Fatalf("API calls %v, want one get of the pod and one of the Sandbox", verbs)
	}
}

// TestNewServerNeedsRuntimeClasses: with no allowed RuntimeClass the
// server would refuse every certificate, so it does not start.
func TestNewServerNeedsRuntimeClasses(t *testing.T) {
	if _, err := NewServer(td, installN, k8sfake.NewClientset(), metadatafake.NewSimpleMetadataClient(sandboxScheme()), staticCA{}, nil); err == nil {
		t.Fatal("NewServer accepted an empty RuntimeClass set")
	}
}

// TestSetLifetime: the test-only knob shortens the leaf's lifetime,
// keeps the backdate and the 90% refresh, and refuses to lengthen it past
// the profile's hour or shorten it below a minute.
func TestSetLifetime(t *testing.T) {
	f := defaultFixture(t)
	for _, bad := range []time.Duration{0, 59 * time.Second, Lifetime + time.Second, 2 * time.Hour} {
		if err := f.srv.SetLifetime(bad); err == nil {
			t.Errorf("SetLifetime(%s) accepted", bad)
		}
	}
	if err := f.srv.SetLifetime(3 * time.Minute); err != nil {
		t.Fatal(err)
	}
	key := p256(t)
	req := request(t, func(r *identityv1.MintSandboxCertificateRequest) { r.CertificateSigningRequest = csrFor(t, key, nil) })
	resp, err := f.srv.MintSandboxCertificate(nodeCtx(t), req)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(resp.CertificateChain[0])
	if err != nil {
		t.Fatal(err)
	}
	now := f.now.Truncate(time.Second)
	if !leaf.NotBefore.Equal(now.Add(-Backdate)) || !leaf.NotAfter.Equal(now.Add(3*time.Minute)) {
		t.Errorf("validity %s..%s, want issue time %s -60s / +3m", leaf.NotBefore, leaf.NotAfter, now)
	}
	if want := leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) * 9 / 10); !resp.RefreshAfter.AsTime().Equal(want) {
		t.Errorf("refresh_after %v, want %v", resp.RefreshAfter.AsTime(), want)
	}
}

// TestCappedAtIntermediate: a Sandbox Certificate never outlives the
// intermediate that signs it; within the intermediate's last hour the leaf
// ends with it, and refresh_after stays at 90% of the shorter window.
func TestCappedAtIntermediate(t *testing.T) {
	f := defaultFixture(t)
	f.ca = newCA(t, localca.KeyTypeECDSAP256, 30*time.Minute)
	f.srv.cas = staticCA{f.ca}
	key := p256(t)
	req := request(t, func(r *identityv1.MintSandboxCertificateRequest) { r.CertificateSigningRequest = csrFor(t, key, nil) })
	resp, err := f.srv.MintSandboxCertificate(nodeCtx(t), req)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(resp.CertificateChain[0])
	if err != nil {
		t.Fatal(err)
	}
	if !leaf.NotAfter.Equal(f.ca.Certificate.NotAfter) || !resp.NotAfter.AsTime().Equal(leaf.NotAfter) {
		t.Fatalf("leaf ends %s, intermediate %s", leaf.NotAfter, f.ca.Certificate.NotAfter)
	}
	if want := leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) * 9 / 10); !resp.RefreshAfter.AsTime().Equal(want) {
		t.Errorf("refresh_after %v, want %v", resp.RefreshAfter.AsTime(), want)
	}
}

func TestIssueSecondSandbox(t *testing.T) {
	f := defaultFixture(t)
	key := p256(t)
	req := &identityv1.MintSandboxCertificateRequest{
		PodNamespace: ns, PodName: second, PodUid: "4e1f2a3b-5c6d-4e7f-8a9b-0c1d2e3f4a05",
		CertificateSigningRequest: csrFor(t, key, nil),
	}
	resp, err := f.srv.MintSandboxCertificate(nodeCtx(t), req)
	if err != nil {
		t.Fatal(err)
	}
	leaf := checkProfile(t, f, resp, &key.PublicKey)
	if leaf.URIs[0].String() != "spiffe://boxe.local/ns/research/sandbox/build-7" {
		t.Fatalf("SPIFFE ID %s", leaf.URIs[0])
	}
	if resp.Identity.ClaimName != second || resp.Identity.ClaimUid != secondClaimUID || resp.Identity.SpiffeId != leaf.URIs[0].String() {
		t.Fatalf("identity %v", resp.Identity)
	}
	// Two calls, two certificates: no deduplication, new serial each time.
	resp2, err := f.srv.MintSandboxCertificate(nodeCtx(t), req)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(resp.CertificateChain[0], resp2.CertificateChain[0]) {
		t.Fatal("second call returned the same certificate")
	}
}

var (
	oidSAN  = asn1.ObjectIdentifier{2, 5, 29, 17}
	oidBC   = asn1.ObjectIdentifier{2, 5, 29, 19}
	oidKU   = asn1.ObjectIdentifier{2, 5, 29, 15}
	oidEKU  = asn1.ObjectIdentifier{2, 5, 29, 37}
	oidSKI  = asn1.ObjectIdentifier{2, 5, 29, 14}
	oidAKI  = asn1.ObjectIdentifier{2, 5, 29, 35}
	oidSbx  = boxex509.OIDSandboxIdentity
	profile = map[string]bool{ // OID -> critical
		oidSAN.String(): true, oidBC.String(): true, oidKU.String(): true,
		oidEKU.String(): false, oidSKI.String(): false, oidAKI.String(): false, oidSbx.String(): false,
	}
)

// checkProfile checks the response and its leaf against every field of the
// Sandbox Certificate profile, and returns the leaf.
func checkProfile(t *testing.T, f *fixture, resp *identityv1.MintSandboxCertificateResponse, key *ecdsa.PublicKey) *x509.Certificate {
	t.Helper()
	ca := f.ca
	if len(resp.CertificateChain) != 2 || !bytes.Equal(resp.CertificateChain[1], ca.Certificate.Raw) {
		t.Fatalf("chain has %d certificates; want the leaf and the intermediate, never the root", len(resp.CertificateChain))
	}
	leaf, err := x509.ParseCertificate(resp.CertificateChain[0])
	if err != nil {
		t.Fatal(err)
	}
	if leaf.Version != 3 {
		t.Errorf("version %d", leaf.Version)
	}
	if leaf.SerialNumber.Sign() <= 0 || leaf.SerialNumber.BitLen() > 127 || leaf.SerialNumber.BitLen() < 64 {
		t.Errorf("serial %x is not 16 random bytes with the top bit cleared", leaf.SerialNumber)
	}
	if leaf.SignatureAlgorithm != x509.ECDSAWithSHA256 {
		t.Errorf("signature algorithm %s", leaf.SignatureAlgorithm)
	}
	if !bytes.Equal(leaf.RawIssuer, ca.Certificate.RawSubject) {
		t.Errorf("issuer %s is not the intermediate's subject", leaf.Issuer)
	}
	if !bytes.Equal(leaf.RawSubject, []byte{0x30, 0x00}) {
		t.Errorf("subject %q is not empty", leaf.Subject)
	}
	if !key.Equal(leaf.PublicKey) {
		t.Errorf("public key is not the CSR's")
	}
	now := f.now.Truncate(time.Second)
	if !leaf.NotBefore.Equal(now.Add(-60*time.Second)) || !leaf.NotAfter.Equal(now.Add(60*time.Minute)) {
		t.Errorf("validity %s..%s, want issue time %s -60s / +60m", leaf.NotBefore, leaf.NotAfter, now)
	}
	if len(leaf.URIs) != 1 || len(leaf.DNSNames)+len(leaf.IPAddresses)+len(leaf.EmailAddresses) != 0 {
		t.Errorf("SANs: URIs %v DNS %v IP %v email %v", leaf.URIs, leaf.DNSNames, leaf.IPAddresses, leaf.EmailAddresses)
	}
	if !leaf.BasicConstraintsValid || leaf.IsCA {
		t.Errorf("basic constraints: valid=%v CA=%v", leaf.BasicConstraintsValid, leaf.IsCA)
	}
	if leaf.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Errorf("key usage %b", leaf.KeyUsage)
	}
	if !slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}) || len(leaf.UnknownExtKeyUsage) != 0 {
		t.Errorf("extended key usage %v %v", leaf.ExtKeyUsage, leaf.UnknownExtKeyUsage)
	}
	if len(leaf.SubjectKeyId) == 0 || !bytes.Equal(leaf.AuthorityKeyId, ca.Certificate.SubjectKeyId) {
		t.Errorf("SKI %x AKI %x (CA SKI %x)", leaf.SubjectKeyId, leaf.AuthorityKeyId, ca.Certificate.SubjectKeyId)
	}
	if len(leaf.Extensions) != len(profile) {
		t.Errorf("%d extensions, want %d", len(leaf.Extensions), len(profile))
	}
	for _, e := range leaf.Extensions {
		crit, ok := profile[e.Id.String()]
		if !ok {
			t.Errorf("unexpected extension %s", e.Id)
		} else if e.Critical != crit {
			t.Errorf("extension %s critical=%v, want %v", e.Id, e.Critical, crit)
		}
	}
	if len(leaf.CRLDistributionPoints)+len(leaf.OCSPServer)+len(leaf.IssuingCertificateURL) != 0 {
		t.Errorf("revocation pointers present")
	}
	// The verifier rules accept it with its intermediate, against the root
	// alone, and not without the intermediate.
	inter, err := x509.ParseCertificate(resp.CertificateChain[1])
	if err != nil {
		t.Fatal(err)
	}
	v, err := sandboxcert.Verify([]*x509.Certificate{leaf, inter}, ca.Roots(), td, f.now)
	if err != nil {
		t.Fatalf("issued certificate fails sandboxcert.Verify: %v", err)
	}
	if _, err := sandboxcert.Verify([]*x509.Certificate{leaf}, ca.Roots(), td, f.now); err == nil {
		t.Fatal("the leaf verified without its intermediate")
	}
	if v.SPIFFEID.String() != resp.Identity.SpiffeId || v.Identity.PodUID != resp.Identity.PodUid ||
		v.Identity.SandboxUID != resp.Identity.SandboxUid || v.Identity.Namespace != resp.Identity.Namespace ||
		v.Identity.SandboxName != resp.Identity.SandboxName || v.Identity.ClaimName != resp.Identity.ClaimName ||
		v.Identity.ClaimUID != resp.Identity.ClaimUid {
		t.Errorf("response identity %v differs from the certificate's %+v", resp.Identity, v)
	}
	// Timestamps equal the leaf's; refresh at 90% of the window.
	if !resp.NotBefore.AsTime().Equal(leaf.NotBefore) || !resp.NotAfter.AsTime().Equal(leaf.NotAfter) {
		t.Errorf("response validity %v..%v", resp.NotBefore.AsTime(), resp.NotAfter.AsTime())
	}
	if want := leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) * 9 / 10); !resp.RefreshAfter.AsTime().Equal(want) {
		t.Errorf("refresh_after %v, want %v", resp.RefreshAfter.AsTime(), want)
	}
	return leaf
}

// TestChecks runs every refusal of the contract, each with its exact code and
// reason, including requests that fail several checks to show the order.
func TestChecks(t *testing.T) {
	type tc struct {
		name   string
		ctx    func(t *testing.T) context.Context
		req    func(t *testing.T) *identityv1.MintSandboxCertificateRequest
		setup  func(t *testing.T, f *fixture)
		code   codes.Code
		reason identityv1.FailureReason
	}
	withReq := func(m ...func(*identityv1.MintSandboxCertificateRequest)) func(t *testing.T) *identityv1.MintSandboxCertificateRequest {
		return func(t *testing.T) *identityv1.MintSandboxCertificateRequest { return request(t, m...) }
	}
	caller := func(uris []string, pid *boxex509.ComponentPodIdentity) func(t *testing.T) context.Context {
		return func(t *testing.T) context.Context { return asCaller(callerCert(t, uris, pid)) }
	}
	setPod := func(p *corev1.Pod) func(t *testing.T, f *fixture) {
		return func(t *testing.T, f *fixture) {
			if err := f.pods.Tracker().Update(corev1.SchemeGroupVersion.WithResource("pods"), p, p.Namespace); err != nil {
				t.Fatal(err)
			}
		}
	}
	setSandbox := func(s *metav1.PartialObjectMetadata) func(t *testing.T, f *fixture) {
		return func(t *testing.T, f *fixture) {
			if err := f.sbx.Tracker().Update(SandboxGVR, s, s.Namespace); err != nil {
				t.Fatal(err)
			}
		}
	}
	// inNamespace puts the claimed pod and its Sandbox in namespace n.
	inNamespace := func(n string) func(t *testing.T, f *fixture) {
		return func(t *testing.T, f *fixture) {
			p := claimedPod(func(p *corev1.Pod) { p.Namespace = n })
			if err := f.pods.Tracker().Add(p); err != nil {
				t.Fatal(err)
			}
			sb := sandbox(podName, sbxUID, claimOwner)
			sb.Namespace = n
			if err := f.sbx.Tracker().Create(SandboxGVR, sb, n); err != nil {
				t.Fatal(err)
			}
		}
	}
	deleteSandbox := func(t *testing.T, f *fixture) {
		if err := f.sbx.Tracker().Delete(SandboxGVR, ns, podName); err != nil {
			t.Fatal(err)
		}
	}
	failGet := func(resource string) func(t *testing.T, f *fixture) {
		return func(t *testing.T, f *fixture) {
			react := func(k8stesting.Action) (bool, runtime.Object, error) { return true, nil, errors.New("etcd is on fire") }
			if resource == "pods" {
				f.pods.PrependReactor("get", "pods", react)
			} else {
				f.sbx.PrependReactor("get", "sandboxes", react)
			}
		}
	}
	setCA := func(p *localca.CA) func(t *testing.T, f *fixture) {
		return func(t *testing.T, f *fixture) { f.srv.cas = staticCA{p} }
	}
	badSig := func(t *testing.T) []byte {
		der := csrFor(t, p256(t), nil)
		der[len(der)-3] ^= 0xff
		return der
	}
	keyCSR := func(k crypto.Signer) func(t *testing.T) *identityv1.MintSandboxCertificateRequest {
		return func(t *testing.T) *identityv1.MintSandboxCertificateRequest {
			return request(t, func(r *identityv1.MintSandboxCertificateRequest) { r.CertificateSigningRequest = csrFor(t, k, nil) })
		}
	}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	now := metav1.Now()
	pid := func(m func(*boxex509.ComponentPodIdentity)) *boxex509.ComponentPodIdentity {
		p := nodePID(myNode)
		m(p)
		return p
	}

	cases := []tc{
		// 1. Caller is boxe-node.
		{name: "no peer", ctx: func(*testing.T) context.Context { return context.Background() }, code: codes.PermissionDenied, reason: identityv1.FailureReason_CALLER_NOT_NODE_AGENT},
		{name: "peer without TLS", ctx: func(*testing.T) context.Context {
			return peer.NewContext(context.Background(), &peer.Peer{Addr: &net.TCPAddr{}})
		}, code: codes.PermissionDenied, reason: identityv1.FailureReason_CALLER_NOT_NODE_AGENT},
		{name: "another component", ctx: caller([]string{"spiffe://boxe.local/ns/boxe-system/sa/boxe-egress"}, pid(func(p *boxex509.ComponentPodIdentity) { p.ServiceAccountName = "boxe-egress" })),
			code: codes.PermissionDenied, reason: identityv1.FailureReason_CALLER_NOT_NODE_AGENT},
		{name: "boxe-node service account in another namespace", ctx: caller([]string{"spiffe://boxe.local/ns/evil/sa/boxe-node"}, pid(func(p *boxex509.ComponentPodIdentity) { p.Namespace = "evil" })),
			code: codes.PermissionDenied, reason: identityv1.FailureReason_CALLER_NOT_NODE_AGENT},
		{name: "boxe-node of another trust domain", ctx: caller([]string{"spiffe://example.org/ns/boxe-system/sa/boxe-node"}, nodePID(myNode)),
			code: codes.PermissionDenied, reason: identityv1.FailureReason_CALLER_NOT_NODE_AGENT},
		{name: "two URI SANs", ctx: caller([]string{nodeID, "spiffe://boxe.local/x"}, nodePID(myNode)),
			code: codes.PermissionDenied, reason: identityv1.FailureReason_CALLER_NOT_NODE_AGENT},
		{name: "no URI SAN", ctx: caller(nil, nodePID(myNode)), code: codes.PermissionDenied, reason: identityv1.FailureReason_CALLER_NOT_NODE_AGENT},
		{name: "not boxe-node, invalid request: caller first", ctx: caller([]string{"spiffe://boxe.local/ns/x/sa/y"}, nil),
			req: func(*testing.T) *identityv1.MintSandboxCertificateRequest {
				return &identityv1.MintSandboxCertificateRequest{}
			},
			code: codes.PermissionDenied, reason: identityv1.FailureReason_CALLER_NOT_NODE_AGENT},

		// 2. Caller's pod identity extension.
		{name: "no pod identity extension", ctx: caller([]string{nodeID}, nil), code: codes.Unauthenticated, reason: identityv1.FailureReason_CALLER_IDENTITY_MISSING},
		{name: "pod identity of another service account", ctx: caller([]string{nodeID}, pid(func(p *boxex509.ComponentPodIdentity) { p.ServiceAccountName = "boxe-egress" })),
			code: codes.Unauthenticated, reason: identityv1.FailureReason_CALLER_IDENTITY_MISSING},
		{name: "pod identity with empty node", ctx: caller([]string{nodeID}, pid(func(p *boxex509.ComponentPodIdentity) { p.NodeName = "" })),
			code: codes.Unauthenticated, reason: identityv1.FailureReason_CALLER_IDENTITY_MISSING},
		{name: "pod identity version 2", ctx: caller([]string{nodeID}, pid(func(p *boxex509.ComponentPodIdentity) { p.Version = 2 })),
			code: codes.Unauthenticated, reason: identityv1.FailureReason_CALLER_IDENTITY_MISSING},
		{name: "no extension, invalid request: caller first", ctx: caller([]string{nodeID}, nil),
			req: func(*testing.T) *identityv1.MintSandboxCertificateRequest {
				return &identityv1.MintSandboxCertificateRequest{}
			},
			code: codes.Unauthenticated, reason: identityv1.FailureReason_CALLER_IDENTITY_MISSING},

		// 3. Request fields.
		{name: "empty request", req: func(*testing.T) *identityv1.MintSandboxCertificateRequest {
			return &identityv1.MintSandboxCertificateRequest{}
		},
			code: codes.InvalidArgument, reason: identityv1.FailureReason_REQUEST_INVALID},
		{name: "no namespace", req: withReq(func(r *identityv1.MintSandboxCertificateRequest) { r.PodNamespace = "" }), code: codes.InvalidArgument, reason: identityv1.FailureReason_REQUEST_INVALID},
		{name: "namespace not a label", req: withReq(func(r *identityv1.MintSandboxCertificateRequest) { r.PodNamespace = "a.b" }), code: codes.InvalidArgument, reason: identityv1.FailureReason_REQUEST_INVALID},
		{name: "upper-case namespace", req: withReq(func(r *identityv1.MintSandboxCertificateRequest) { r.PodNamespace = "Research" }), code: codes.InvalidArgument, reason: identityv1.FailureReason_REQUEST_INVALID},
		{name: "no pod name", req: withReq(func(r *identityv1.MintSandboxCertificateRequest) { r.PodName = "" }), code: codes.InvalidArgument, reason: identityv1.FailureReason_REQUEST_INVALID},
		{name: "pod name with slash", req: withReq(func(r *identityv1.MintSandboxCertificateRequest) { r.PodName = "a/b" }), code: codes.InvalidArgument, reason: identityv1.FailureReason_REQUEST_INVALID},
		{name: "no pod UID", req: withReq(func(r *identityv1.MintSandboxCertificateRequest) { r.PodUid = "" }), code: codes.InvalidArgument, reason: identityv1.FailureReason_REQUEST_INVALID},
		{name: "pod UID with odd characters", req: withReq(func(r *identityv1.MintSandboxCertificateRequest) { r.PodUid = "x/../y" }), code: codes.InvalidArgument, reason: identityv1.FailureReason_REQUEST_INVALID},
		{name: "no CSR", req: withReq(func(r *identityv1.MintSandboxCertificateRequest) { r.CertificateSigningRequest = nil }), code: codes.InvalidArgument, reason: identityv1.FailureReason_REQUEST_INVALID},
		{name: "CSR over 4096 bytes", req: withReq(func(r *identityv1.MintSandboxCertificateRequest) { r.CertificateSigningRequest = make([]byte, 4097) }), code: codes.InvalidArgument, reason: identityv1.FailureReason_REQUEST_INVALID},
		{name: "invalid request for a pod on another node: fields first", setup: setPod(claimedPod(func(p *corev1.Pod) { p.Spec.NodeName = "boxe-worker2" })),
			req: withReq(func(r *identityv1.MintSandboxCertificateRequest) { r.PodUid = "" }), code: codes.InvalidArgument, reason: identityv1.FailureReason_REQUEST_INVALID},

		// 4. CSR parses and verifies.
		{name: "CSR garbage", req: withReq(func(r *identityv1.MintSandboxCertificateRequest) { r.CertificateSigningRequest = []byte("not DER") }), code: codes.InvalidArgument, reason: identityv1.FailureReason_CSR_INVALID},
		{name: "CSR signature broken", req: func(t *testing.T) *identityv1.MintSandboxCertificateRequest {
			return request(t, func(r *identityv1.MintSandboxCertificateRequest) { r.CertificateSigningRequest = badSig(t) })
		}, code: codes.InvalidArgument, reason: identityv1.FailureReason_CSR_INVALID},
		{name: "CSR is a certificate", req: func(t *testing.T) *identityv1.MintSandboxCertificateRequest {
			return request(t, func(r *identityv1.MintSandboxCertificateRequest) {
				r.CertificateSigningRequest = callerCert(t, []string{nodeID}, nil).Raw
			})
		}, code: codes.InvalidArgument, reason: identityv1.FailureReason_CSR_INVALID},
		{name: "bad CSR for a missing pod: CSR first", setup: func(t *testing.T, f *fixture) {
			_ = f.pods.Tracker().Delete(corev1.SchemeGroupVersion.WithResource("pods"), ns, podName)
		}, req: withReq(func(r *identityv1.MintSandboxCertificateRequest) { r.CertificateSigningRequest = []byte{0x30} }),
			code: codes.InvalidArgument, reason: identityv1.FailureReason_CSR_INVALID},

		// 5. Key type.
		{name: "P-384 key", req: keyCSR(p384), code: codes.InvalidArgument, reason: identityv1.FailureReason_KEY_TYPE_UNSUPPORTED},
		{name: "RSA key", req: keyCSR(rsaKey), code: codes.InvalidArgument, reason: identityv1.FailureReason_KEY_TYPE_UNSUPPORTED},
		{name: "Ed25519 key", req: keyCSR(edKey), code: codes.InvalidArgument, reason: identityv1.FailureReason_KEY_TYPE_UNSUPPORTED},

		// 6. Pod GET.
		{name: "pod not found", req: withReq(func(r *identityv1.MintSandboxCertificateRequest) { r.PodName = "nope" }), code: codes.NotFound, reason: identityv1.FailureReason_POD_NOT_FOUND},
		{name: "pod in another namespace", req: withReq(func(r *identityv1.MintSandboxCertificateRequest) { r.PodNamespace = "other" }), code: codes.NotFound, reason: identityv1.FailureReason_POD_NOT_FOUND},
		{name: "pod read fails", setup: failGet("pods"), code: codes.Unavailable, reason: identityv1.FailureReason_DEPENDENCY_UNAVAILABLE},

		// 7. Pod on the caller's node.
		{name: "pod on another node", setup: setPod(claimedPod(func(p *corev1.Pod) { p.Spec.NodeName = "boxe-worker2" })), code: codes.PermissionDenied, reason: identityv1.FailureReason_POD_NOT_ON_CALLER_NODE},
		{name: "caller on another node", ctx: caller([]string{nodeID}, nodePID("boxe-worker2")), code: codes.PermissionDenied, reason: identityv1.FailureReason_POD_NOT_ON_CALLER_NODE},
		{name: "pod unscheduled", setup: setPod(claimedPod(func(p *corev1.Pod) { p.Spec.NodeName = "" })), code: codes.PermissionDenied, reason: identityv1.FailureReason_POD_NOT_ON_CALLER_NODE},
		{name: "other node, wrong UID, terminating, unclaimed: node first", setup: func(t *testing.T, f *fixture) {
			setPod(claimedPod(func(p *corev1.Pod) { p.Spec.NodeName = "boxe-worker2"; p.DeletionTimestamp = &now; p.Labels = nil }))(t, f)
		}, req: withReq(func(r *identityv1.MintSandboxCertificateRequest) { r.PodUid = "other-uid" }), code: codes.PermissionDenied, reason: identityv1.FailureReason_POD_NOT_ON_CALLER_NODE},

		// 8. Pod UID.
		{name: "wrong pod UID", req: withReq(func(r *identityv1.MintSandboxCertificateRequest) { r.PodUid = "aaaaaaaa-1f6c-4e2a-8b3d-2a6c9e0f4b12" }), code: codes.Aborted, reason: identityv1.FailureReason_POD_UID_MISMATCH},
		{name: "wrong UID of a terminating pod: UID first", setup: setPod(claimedPod(func(p *corev1.Pod) { p.DeletionTimestamp = &now })),
			req: withReq(func(r *identityv1.MintSandboxCertificateRequest) { r.PodUid = "other-uid" }), code: codes.Aborted, reason: identityv1.FailureReason_POD_UID_MISMATCH},

		// 9. Active.
		{name: "terminating", setup: setPod(claimedPod(func(p *corev1.Pod) { p.DeletionTimestamp = &now })), code: codes.FailedPrecondition, reason: identityv1.FailureReason_POD_NOT_ACTIVE},
		{name: "succeeded", setup: setPod(claimedPod(func(p *corev1.Pod) { p.Status.Phase = corev1.PodSucceeded })), code: codes.FailedPrecondition, reason: identityv1.FailureReason_POD_NOT_ACTIVE},
		{name: "failed", setup: setPod(claimedPod(func(p *corev1.Pod) { p.Status.Phase = corev1.PodFailed })), code: codes.FailedPrecondition, reason: identityv1.FailureReason_POD_NOT_ACTIVE},
		{name: "unknown phase", setup: setPod(claimedPod(func(p *corev1.Pod) { p.Status.Phase = corev1.PodUnknown })), code: codes.FailedPrecondition, reason: identityv1.FailureReason_POD_NOT_ACTIVE},
		{name: "terminating and not a Sandbox pod: active first", setup: setPod(claimedPod(func(p *corev1.Pod) { p.DeletionTimestamp = &now; p.OwnerReferences = nil })),
			code: codes.FailedPrecondition, reason: identityv1.FailureReason_POD_NOT_ACTIVE},

		// 10. Sandbox and binding.
		{name: "pod has no owner", setup: setPod(claimedPod(func(p *corev1.Pod) { p.OwnerReferences = nil })), code: codes.NotFound, reason: identityv1.FailureReason_SANDBOX_NOT_FOUND},
		{name: "pod owned by a ReplicaSet", setup: setPod(claimedPod(func(p *corev1.Pod) {
			p.OwnerReferences = []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: podName, UID: sbxUID, Controller: &yes}}
		})), code: codes.NotFound, reason: identityv1.FailureReason_SANDBOX_NOT_FOUND},
		{name: "Sandbox not found", setup: deleteSandbox, code: codes.NotFound, reason: identityv1.FailureReason_SANDBOX_NOT_FOUND},
		{name: "Sandbox re-created with another UID", setup: setSandbox(sandbox(podName, "new-uid", claimOwner)), code: codes.NotFound, reason: identityv1.FailureReason_SANDBOX_NOT_FOUND},
		{name: "Sandbox read fails", setup: failGet("sandboxes"), code: codes.Unavailable, reason: identityv1.FailureReason_DEPENDENCY_UNAVAILABLE},

		// 11. Claimed.
		{name: "unclaimed warm-pool Sandbox", setup: func(t *testing.T, f *fixture) {
			setPod(claimedPod(func(p *corev1.Pod) {
				p.Labels = map[string]string{sandboxbinding.LabelWarmPoolSandbox: "x"}
				p.Annotations = nil
			}))(t, f)
			setSandbox(sandbox(podName, sbxUID, poolOwner))(t, f)
		}, code: codes.FailedPrecondition, reason: identityv1.FailureReason_SANDBOX_NOT_CLAIMED},
		{name: "Sandbox with no owner", setup: func(t *testing.T, f *fixture) {
			setPod(claimedPod(func(p *corev1.Pod) { p.Labels, p.Annotations = nil, nil }))(t, f)
			setSandbox(sandbox(podName, sbxUID))(t, f)
		}, code: codes.FailedPrecondition, reason: identityv1.FailureReason_SANDBOX_NOT_CLAIMED},
		{name: "adoption in progress", setup: setPod(claimedPod(func(p *corev1.Pod) { p.Labels = nil })), code: codes.FailedPrecondition, reason: identityv1.FailureReason_SANDBOX_NOT_CLAIMED},
		{name: "claim UID label of another claim", setup: setPod(claimedPod(func(p *corev1.Pod) { p.Labels[sandboxbinding.LabelClaimUID] = "other" })),
			code: codes.FailedPrecondition, reason: identityv1.FailureReason_BINDING_AMBIGUOUS},
		{name: "claim and warm pool owners", setup: setSandbox(sandbox(podName, sbxUID, claimOwner, poolOwner)), code: codes.FailedPrecondition, reason: identityv1.FailureReason_BINDING_AMBIGUOUS},

		// 12. An allowed RuntimeClass.
		{name: "runc: no RuntimeClass", setup: setPod(claimedPod(func(p *corev1.Pod) { p.Spec.RuntimeClassName = nil })),
			code: codes.PermissionDenied, reason: identityv1.FailureReason_RUNTIME_CLASS_NOT_ALLOWED},
		{name: "RuntimeClass outside the install's set", setup: setPod(claimedPod(func(p *corev1.Pod) { p.Spec.RuntimeClassName = ptr.To("gvisor") })),
			code: codes.PermissionDenied, reason: identityv1.FailureReason_RUNTIME_CLASS_NOT_ALLOWED},
		{name: "empty RuntimeClass", setup: setPod(claimedPod(func(p *corev1.Pod) { p.Spec.RuntimeClassName = ptr.To("") })),
			code: codes.PermissionDenied, reason: identityv1.FailureReason_RUNTIME_CLASS_NOT_ALLOWED},
		{name: "not a Sandbox and runc: not-found first", setup: setPod(claimedPod(func(p *corev1.Pod) { p.OwnerReferences = nil; p.Spec.RuntimeClassName = nil })),
			code: codes.NotFound, reason: identityv1.FailureReason_SANDBOX_NOT_FOUND},

		// 12b. Not in a system namespace: admission does not police
		// them, so a well-formed, claimed Kata pod there is refused too.
		{name: "Sandbox pod in kube-system", setup: inNamespace("kube-system"),
			req:  withReq(func(r *identityv1.MintSandboxCertificateRequest) { r.PodNamespace = "kube-system" }),
			code: codes.PermissionDenied, reason: identityv1.FailureReason_SANDBOX_IN_SYSTEM_NAMESPACE},
		{name: "Sandbox pod in boxe-system", setup: inNamespace("boxe-system"),
			req:  withReq(func(r *identityv1.MintSandboxCertificateRequest) { r.PodNamespace = "boxe-system" }),
			code: codes.PermissionDenied, reason: identityv1.FailureReason_SANDBOX_IN_SYSTEM_NAMESPACE},

		// 13. Signing.
		{name: "CA not loaded", setup: setCA(nil), code: codes.Unavailable, reason: identityv1.FailureReason_DEPENDENCY_UNAVAILABLE},
		{name: "CA expired", setup: func(t *testing.T, f *fixture) {
			ca := newCA(t, localca.KeyTypeECDSAP256, 30*time.Minute)
			f.now = ca.Certificate.NotAfter.Add(time.Second)
			setCA(ca)(t, f)
		}, code: codes.Internal, reason: identityv1.FailureReason_SIGNING_FAILED},
		{name: "Ed25519 CA cannot sign ecdsa-with-SHA256", setup: func(t *testing.T, f *fixture) { setCA(newCA(t, localca.KeyTypeED25519, 24*time.Hour))(t, f) },
			code: codes.Internal, reason: identityv1.FailureReason_SIGNING_FAILED},
	}
	seen := map[string]bool{}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := defaultFixture(t)
			if c.setup != nil {
				c.setup(t, f)
			}
			ctx := nodeCtx(t)
			if c.ctx != nil {
				ctx = c.ctx(t)
			}
			req := request(t)
			if c.req != nil {
				req = c.req(t)
			}
			resp, err := f.srv.MintSandboxCertificate(ctx, req)
			if resp != nil {
				t.Fatalf("issued a certificate: %v", resp.Identity)
			}
			assertRefused(t, err, c.code, c.reason, req)
		})
		seen[c.reason.String()] = true
	}
	// Every FailureReason MintSandboxCertificate can return is exercised.
	for name, v := range identityv1.FailureReason_value {
		if v != 0 && !seen[name] && !tokenOnlyReasons[name] {
			t.Errorf("no test for %s", name)
		}
	}
}
