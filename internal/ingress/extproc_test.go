package ingress

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/protobuf/proto"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/localca"
	"github.com/boxeai/boxe/internal/sandboxtoken"
	"github.com/boxeai/boxe/internal/spiffeid"
	"github.com/boxeai/boxe/internal/tunnel/tunneltest"
)

const (
	runnerID = "spiffe://boxe.local/ns/ci/sa/runner"
	webHost  = "8080-alice-1.research.sandboxes.internal"
)

type harness struct {
	t       *testing.T
	s       *Server
	c       *fakeCluster
	pol     *fakePolicies
	out     *syncBuffer
	ca      *tunneltest.CA
	keys    *sandboxtoken.Pool
	now     time.Time
	unknown int
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	ca, err := tunneltest.NewCA("component")
	if err != nil {
		t.Fatal(err)
	}
	k, err := sandboxtoken.GenerateKey(2048, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	pool, err := sandboxtoken.NewPool(k)
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, c: newCluster(), out: &syncBuffer{}, ca: ca, keys: pool, now: time.Now()}
	// The target: claim alice-1 of Sandbox coding-x, serving 8080 and 9000.
	h.c.add("coding-x", "sbx-a", "alice-1", "claim-a", "", map[string]string{"boxe.dev/profile": "coding"}, 8080, 9000)
	h.c.pods[teamNS+"/coding-x"].Annotations[AnnotationCreator] = "oidc:alice"
	// A calling Sandbox: claim bob-1 of Sandbox coding-y.
	h.c.add("coding-y", "sbx-b", "bob-1", "claim-b", "", map[string]string{"boxe.dev/profile": "coding"}, 8080)
	h.pol = &fakePolicies{list: []*v1alpha1.IngressPolicy{{
		ObjectMeta: metav1.ObjectMeta{Namespace: teamNS, Name: "coding"},
		Spec: v1alpha1.IngressPolicySpec{
			SandboxSelector: v1alpha1.SandboxLabelSelector{MatchLabels: map[string]string{"boxe.dev/profile": "coding"}},
			Rules: []v1alpha1.IngressRule{
				{Ports: []v1alpha1.Port{8080, 7070}, From: []v1alpha1.CallerSelector{
					{Sandboxes: &v1alpha1.SandboxLabelSelector{MatchLabels: map[string]string{"boxe.dev/profile": "coding"}}},
					{SPIFFEIDs: []v1alpha1.ComponentSPIFFEID{runnerID}},
				}},
			},
		},
	}}}
	h.s = &Server{
		TrustDomain: td, Domain: domain, Issuer: issuer, Audience: DefaultAudience,
		Cluster: h.c, Policies: h.pol,
		Roots:      func() *x509.CertPool { return ca.Pool() },
		Keys:       func() map[string]*rsa.PublicKey { return pool.PublicKeys() },
		UnknownKey: func() { h.unknown++ },
		Events:     &Events{W: h.out, Instance: "boxe-ingress-x"},
		Now:        func() time.Time { return h.now },
	}
	return h
}

type req struct {
	attrs map[string]string
	hdrs  map[string][]string
}

func (h *harness) request(host string) req {
	return req{attrs: map[string]string{AttrSNI: host}, hdrs: map[string][]string{
		":method": {"GET"}, ":path": {"/hello?x=1"}, ":authority": {host}, "x-request-id": {"r-1"},
	}}
}

func (h *harness) asService(r req, id string) req {
	cert, err := h.ca.ComponentCert(spiffeid.MustParse(id))
	if err != nil {
		h.t.Fatal(err)
	}
	r.attrs[AttrPeerCert] = peerAttr(cert)
	return r
}

func (h *harness) asSandbox(r req, tok string) req {
	r.hdrs[HeaderSandboxToken] = []string{tok}
	return r
}

func (h *harness) bobToken(aud string, iat time.Time) string {
	return mintToken(h.t, h.keys, "spiffe://boxe.local/ns/research/sandbox/bob-1", aud,
		sandboxtoken.SandboxClaim{Namespace: teamNS, SandboxName: "coding-y", SandboxUID: "sbx-b", ClaimName: "bob-1", ClaimUID: "claim-b"}, iat)
}

func (h *harness) handle(r req) *extprocv3.ProcessingResponse {
	return h.s.Handle(r.attrs, r.hdrs)
}

// refused asserts an immediate refusal with reason's wire form and
// exactly one deny event carrying the precise reason.
func (h *harness) refused(r req, reason Reason) map[string]any {
	h.t.Helper()
	ev, _ := h.refusedResponse(r, reason)
	return ev
}

// refusedResponse is refused, also returning the immediate response.
func (h *harness) refusedResponse(r req, reason Reason) (map[string]any, *extprocv3.ImmediateResponse) {
	h.t.Helper()
	resp := h.handle(r)
	im := resp.GetImmediateResponse()
	if im == nil {
		h.t.Fatalf("want refusal %s, got %v", reason, resp)
	}
	if got := string(im.GetHeaders().GetSetHeaders()[0].GetHeader().GetRawValue()); got != WireReason(reason) {
		h.t.Fatalf("refused with %s, want %s (%s)", got, WireReason(reason), reason)
	}
	if got := string(im.GetBody()); got != WireReason(reason)+"\n" {
		h.t.Fatalf("body %q for %s", got, reason)
	}
	if int(im.GetStatus().GetCode()) != Status(reason) {
		h.t.Fatalf("status %d for %s", im.GetStatus().GetCode(), reason)
	}
	if resp.GetDynamicMetadata() != nil {
		h.t.Fatal("a refusal carries a delivery target")
	}
	evs := h.out.events(h.t)
	if len(evs) != 1 || evs[0]["reason"] != string(reason) || evs[0]["decision"] != "deny" || evs[0]["stage"] != "ingress" ||
		evs[0]["component"] != "ingress-gateway" {
		h.t.Fatalf("events %v, want one deny %s", evs, reason)
	}
	return evs[0], im
}

// allowed asserts an allow and returns the header mutation and metadata.
func (h *harness) allowed(r req) (*extprocv3.HeaderMutation, map[string]any) {
	h.t.Helper()
	resp := h.handle(r)
	hr := resp.GetRequestHeaders()
	if hr == nil {
		h.t.Fatalf("refused: %v", resp.GetImmediateResponse())
	}
	if !hr.GetResponse().GetClearRouteCache() {
		h.t.Fatal("route cache not cleared")
	}
	md := resp.GetDynamicMetadata().GetFields()[MetadataNamespace].GetStructValue().AsMap()
	if evs := h.out.events(h.t); len(evs) != 0 {
		h.t.Fatalf("an allow wrote %v before its delivery", evs)
	}
	return hr.GetResponse().GetHeaderMutation(), md
}

func TestServiceCallerAllowedAndHeadersRewritten(t *testing.T) {
	h := newHarness(t)
	r := h.asService(h.request(webHost), runnerID)
	r.hdrs["boxe-caller"] = []string{"kind=service, spiffe-id=\"spiffe://boxe.local/ns/boxe-system/sa/boxe-egress\""}
	r.hdrs["x-forwarded-user"] = []string{"admin"}
	r.hdrs["x-forwarded-client-cert"] = []string{"By=x"}
	r.hdrs["boxe-anything"] = []string{"x"}
	r.hdrs["authorization"] = []string{"Bearer app-token"}
	mut, md := h.allowed(r)
	removed := strings.Join(mut.GetRemoveHeaders(), ",")
	for _, want := range []string{"boxe-caller", "x-forwarded-user", "x-forwarded-client-cert", "boxe-anything"} {
		if !strings.Contains(removed, want) {
			t.Errorf("%s not removed: %s", want, removed)
		}
	}
	if strings.Contains(removed, "authorization") || strings.Contains(removed, ":") {
		t.Errorf("removed %s", removed)
	}
	set := mut.GetSetHeaders()
	if len(set) != 1 || set[0].GetHeader().GetKey() != HeaderCaller ||
		string(set[0].GetHeader().GetRawValue()) != `kind=service, spiffe-id="`+runnerID+`"` {
		t.Fatalf("set %v", set)
	}
	if md["node"] != "172.18.0.3" || md["authority"] != "pod-sbx-a:8080" || md["namespace"] != teamNS ||
		md["sandbox_name"] != "coding-x" || md["sandbox_uid"] != "sbx-a" {
		t.Fatalf("metadata %v", md)
	}
	var ev Event
	if err := json.Unmarshal([]byte(md["event"].(string)), &ev); err != nil {
		t.Fatal(err)
	}
	if ev.Decision != "allow" || ev.Reason != ReasonRuleMatched || ev.Caller.SPIFFEID != runnerID ||
		ev.Sandbox.SPIFFEID != "spiffe://boxe.local/ns/research/sandbox/alice-1" || ev.Policy.Name != "coding" ||
		ev.Rule.FromIndex != 1 || ev.Rule.Kind != "spiffeIDs" || ev.Destination.Port != 8080 || ev.RequestID != "r-1" ||
		ev.Request.Path != "/hello" || !ev.Request.QueryPresent || ev.Node != "boxe-worker" {
		t.Fatalf("event %+v", ev)
	}
}

func TestSandboxCallerAllowed(t *testing.T) {
	h := newHarness(t)
	_, md := h.allowed(h.asSandbox(h.request(webHost), h.bobToken(DefaultAudience, h.now)))
	var ev Event
	_ = json.Unmarshal([]byte(md["event"].(string)), &ev)
	if ev.Caller.Kind != "sandbox" || ev.Caller.SPIFFEID != "spiffe://boxe.local/ns/research/sandbox/bob-1" ||
		ev.Caller.SandboxUID != "sbx-b" || ev.Rule.Kind != "sandboxes" {
		t.Fatalf("event %+v", ev.Caller)
	}
}

func TestSandboxTokenRefusals(t *testing.T) {
	h := newHarness(t)
	h.refused(h.asSandbox(h.request(webHost), h.bobToken("sts.amazonaws.com", h.now)), ReasonTokenWrongAudience)
	h.refused(h.asSandbox(h.request(webHost), h.bobToken(DefaultAudience, h.now.Add(-11*time.Minute))), ReasonTokenExpired)
	h.refused(h.asSandbox(h.request(webHost), "not.a.token"), ReasonTokenInvalid)
	// Another issuer's key.
	k, _ := sandboxtoken.GenerateKey(2048, h.now)
	other, _ := sandboxtoken.NewPool(k)
	tok := mintToken(t, other, "spiffe://boxe.local/ns/research/sandbox/bob-1", DefaultAudience,
		sandboxtoken.SandboxClaim{Namespace: teamNS, SandboxName: "coding-y", SandboxUID: "sbx-b", ClaimName: "bob-1", ClaimUID: "claim-b"}, h.now)
	h.refused(h.asSandbox(h.request(webHost), tok), ReasonTokenInvalid)
	if h.unknown != 1 {
		t.Fatalf("unknown kid refetches %d, want 1", h.unknown)
	}
	// sub and the claim disagree.
	tok = mintToken(t, h.keys, "spiffe://boxe.local/ns/research/sandbox/alice-1", DefaultAudience,
		sandboxtoken.SandboxClaim{Namespace: teamNS, SandboxName: "coding-y", SandboxUID: "sbx-b", ClaimName: "bob-1", ClaimUID: "claim-b"}, h.now)
	h.refused(h.asSandbox(h.request(webHost), tok), ReasonTokenInvalid)
	// A sub of the old direct form, and a token naming no claim.
	tok = mintToken(t, h.keys, "spiffe://boxe.local/ns/research/direct/coding-y", DefaultAudience,
		sandboxtoken.SandboxClaim{Namespace: teamNS, SandboxName: "coding-y", SandboxUID: "sbx-b"}, h.now)
	h.refused(h.asSandbox(h.request(webHost), tok), ReasonTokenInvalid)
	tok = mintToken(t, h.keys, "spiffe://boxe.local/ns/research/sandbox/coding-y", DefaultAudience,
		sandboxtoken.SandboxClaim{Namespace: teamNS, SandboxName: "coding-y", SandboxUID: "sbx-b"}, h.now)
	h.refused(h.asSandbox(h.request(webHost), tok), ReasonTokenInvalid)
	// Two tokens.
	r := h.asSandbox(h.request(webHost), h.bobToken(DefaultAudience, h.now))
	r.hdrs[HeaderSandboxToken] = append(r.hdrs[HeaderSandboxToken], "x")
	h.refused(r, ReasonTokenInvalid)
	// Keys never loaded.
	h.s.Keys = func() map[string]*rsa.PublicKey { return nil }
	h.refused(h.asSandbox(h.request(webHost), h.bobToken(DefaultAudience, h.now)), ReasonTokenKeysUnavailable)
}

func TestTokenForDeletedOrRecreatedSandbox(t *testing.T) {
	h := newHarness(t)
	tok := h.bobToken(DefaultAudience, h.now)
	h.c.del("coding-y")
	h.refused(h.asSandbox(h.request(webHost), tok), ReasonCallerSandboxNotFound)
	// Re-created under the same names: new Sandbox UID.
	h.c.add("coding-y", "sbx-b2", "bob-1", "claim-b", "", map[string]string{"boxe.dev/profile": "coding"}, 8080)
	h.refused(h.asSandbox(h.request(webHost), tok), ReasonCallerSandboxUIDMismatch)
	// Same Sandbox UID, but its claim was re-created (new claim UID).
	h.c.del("coding-y")
	h.c.add("coding-y", "sbx-b", "bob-1", "claim-b2", "", map[string]string{"boxe.dev/profile": "coding"}, 8080)
	h.refused(h.asSandbox(h.request(webHost), tok), ReasonCallerSandboxUIDMismatch)
	// Back to an unclaimed state: no identity.
	h.c.del("coding-y")
	h.c.add("coding-y", "sbx-b", "", "", "pool", map[string]string{"boxe.dev/profile": "coding"}, 8080)
	h.refused(h.asSandbox(h.request(webHost), tok), ReasonCallerSandboxNoIdentity)
}

func TestServiceCertificateChecks(t *testing.T) {
	h := newHarness(t)
	// A certificate of another CA: a Sandbox Certificate is never a Service.
	sandboxCA, _ := tunneltest.NewCA("sandbox")
	cert, _ := sandboxCA.ComponentCert(spiffeid.MustParse("spiffe://boxe.local/ns/research/sandbox/bob-1"))
	r := h.request(webHost)
	r.attrs[AttrPeerCert] = peerAttr(cert)
	ev := h.refused(r, ReasonCertificateInvalid)
	if p, _ := ev["peer"].(map[string]any); p["uri_san"] != "spiffe://boxe.local/ns/research/sandbox/bob-1" || ev["caller"] != nil {
		t.Fatalf("event %v", ev)
	}
	// The component CA, but a Sandbox's SPIFFE ID form: not a component ID.
	h.refused(h.asService(h.request(webHost), "spiffe://boxe.local/ns/research/sandbox/bob-1"), ReasonCertificateInvalid)
	h.refused(h.asService(h.request(webHost), "spiffe://other.td/ns/ci/sa/runner"), ReasonCertificateInvalid)
	r = h.request(webHost)
	r.attrs[AttrPeerCert] = "%%%"
	h.refused(r, ReasonCertificateInvalid)
	// Allowed ID on a port no rule names; another ID on an allowed port.
	h.refused(h.asService(h.request("9000-alice-1.research.sandboxes.internal"), runnerID), ReasonCallerNotAllowed)
	h.refused(h.asService(h.request(webHost), "spiffe://boxe.local/ns/ci/sa/other"), ReasonCallerNotAllowed)
}

func TestCallerAuthentication(t *testing.T) {
	h := newHarness(t)
	h.refused(h.request(webHost), ReasonCallerUnauthenticated)
	h.refused(h.asSandbox(h.asService(h.request(webHost), runnerID), h.bobToken(DefaultAudience, h.now)), ReasonCallerAmbiguous)
	// Unauthenticated Callers learn nothing about targets: the same refusal
	// for an unknown Sandbox and an undeclared port.
	h.refused(h.request("8080-nobody.research.sandboxes.internal"), ReasonCallerUnauthenticated)
	h.refused(h.request("7070-alice-1.research.sandboxes.internal"), ReasonCallerUnauthenticated)
}

func TestRequestShape(t *testing.T) {
	h := newHarness(t)
	r := h.asService(h.request(webHost), runnerID)
	r.attrs[AttrSNI] = "8080-bob-1.research.sandboxes.internal"
	h.refused(r, ReasonHostSNIMismatch)
	r = h.asService(h.request(webHost), runnerID)
	r.hdrs[":method"] = []string{"CONNECT"}
	h.refused(r, ReasonRequestMalformed)
	r = h.asService(h.request("example.com"), runnerID)
	h.refused(r, ReasonHostUnknown)
	// The port in :authority is not the Sandbox port; the hostname's is.
	r = h.asService(h.request(webHost), runnerID)
	r.hdrs[":authority"] = []string{webHost + ":443"}
	h.allowed(r)
}

func TestTargetsWithoutIdentityAndUnknownTargets(t *testing.T) {
	h := newHarness(t)
	h.c.add("pool-abcde", "sbx-w", "", "", "pool", map[string]string{"boxe.dev/profile": "coding"}, 8080)
	h.c.add("orphan-1", "sbx-n", "", "", "", map[string]string{"boxe.dev/profile": "coding"}, 8080)
	adopting := h.c.add("adopting", "sbx-a", "adopt-1", "claim-a", "", map[string]string{"boxe.dev/profile": "coding"}, 8080)
	delete(adopting.Labels, "agents.x-k8s.io/claim-uid")
	svc := func(host string) req { return h.asService(h.request(host), runnerID) }
	h.refused(svc("8080-nobody.research.sandboxes.internal"), ReasonSandboxNotFound)
	h.refused(svc("8080-alice-1.other.sandboxes.internal"), ReasonSandboxNotFound)
	// A warm-pool Sandbox and a Sandbox no claim owns have no identity and
	// no claim name: nothing reaches them.
	h.refused(svc("8080-pool-abcde.research.sandboxes.internal"), ReasonSandboxNotFound)
	h.refused(svc("8080-orphan-1.research.sandboxes.internal"), ReasonSandboxNotFound)
	// A hostname of the old direct form is outside the scheme.
	h.refused(svc("8080-orphan-1.direct.research.sandboxes.internal"), ReasonHostUnknown)
	// A Sandbox half-way through adoption has no identity yet: refused
	// before the engine.
	h.refused(svc("8080-adopt-1.research.sandboxes.internal"), ReasonSandboxNotClaimed)
	// Ambiguous: the pod names a claim the Sandbox has no owner reference for.
	p := h.c.add("odd", "sbx-o", "", "", "", nil, 8080)
	p.Annotations["agents.x-k8s.io/claim-name"] = "odd-claim"
	h.refused(svc("8080-odd-claim.research.sandboxes.internal"), ReasonBindingAmbiguous)
	// Terminating.
	h.c.pods[teamNS+"/coding-x"].DeletionTimestamp = &metav1.Time{Time: h.now}
	h.refused(svc(webHost), ReasonPodNotActive)
}

func TestPortAndPolicyStates(t *testing.T) {
	h := newHarness(t)
	svc := func(host string) req { return h.asService(h.request(host), runnerID) }
	// 7070: a rule names it, the template does not declare it.
	ev := h.refused(svc("7070-alice-1.research.sandboxes.internal"), ReasonPortNotExposed)
	if ev["sandbox"] == nil || ev["delivery_id"] != nil {
		t.Fatalf("event %v", ev)
	}
	h.pol.ready = errFake
	h.refused(svc(webHost), ReasonPolicyUnknown)
	h.pol.ready = nil
	h.c.ready = errFake
	h.refused(svc(webHost), ReasonIdentityStateUnknown)
	h.refused(h.asSandbox(h.request(webHost), h.bobToken(DefaultAudience, h.now)), ReasonIdentityStateUnknown)
	h.c.ready = nil
	h.pol.list[0].Spec.SandboxSelector.MatchLabels = map[string]string{"boxe.dev/profile": "other"}
	h.refused(svc(webHost), ReasonNoIngressPolicy)
	h.pol.list[0].Spec.SandboxSelector.MatchLabels = map[string]string{"boxe.dev/profile": "coding"}
	h.pol.list[0].Spec.Rules[0].From = nil
	h.refused(svc(webHost), ReasonIngressPolicyInvalid)
	h.pol.list = h.pol.list[:0]
	h.refused(svc(webHost), ReasonNoIngressPolicy)
	// No node address: nothing to deliver to.
	h = newHarness(t)
	delete(h.c.nodes, "boxe-worker")
	h.refused(h.asService(h.request(webHost), runnerID), ReasonSandboxUnreachable)
}

type fakeErr string

func (e fakeErr) Error() string { return string(e) }

const errFake = fakeErr("not synced")

func TestDeliveryLogEmitsAllowWithDeliveryID(t *testing.T) {
	h := newHarness(t)
	_, md := h.allowed(h.asService(h.request(webHost), runnerID))
	evJSON, _ := json.Marshal(md["event"])
	l := &DeliveryLog{Events: h.s.Events}
	rec := func(typ, status, id string) []byte {
		b := `{"src":"delivery","type":"` + typ + `","event":` + string(evJSON) + `,"upstream":"172.18.0.3:9444"`
		if status != "" {
			b += `,"response":{"headers":[{"key":":status","value":"` + status + `"},{"key":"boxe-delivery-id","value":"` + id + `"}]}`
		}
		return []byte(b + "}")
	}
	l.Line(rec("TcpUpstreamConnected", "200", "d-0123456789abcdef"))
	l.Line(rec("TcpConnectionEnd", "200", "d-0123456789abcdef"))
	evs := h.out.events(t)
	if len(evs) != 1 || evs[0]["decision"] != "allow" || evs[0]["delivery_id"] != "d-0123456789abcdef" ||
		evs[0]["delivery_status"] != float64(200) || evs[0]["reason"] != "rule_matched" {
		t.Fatalf("events %v", evs)
	}
	// Refused by the node: one event at the end, with the node's id.
	l.Line(rec("TcpConnectionEnd", "403", "d-00000000000000ff"))
	evs = h.out.events(t)
	if len(evs) != 1 || evs[0]["delivery_id"] != "d-00000000000000ff" || evs[0]["delivery_status"] != float64(403) {
		t.Fatalf("events %v", evs)
	}
	// Never answered; a forged id is dropped.
	l.Line(rec("TcpConnectionEnd", "", ""))
	l.Line(rec("TcpUpstreamConnected", "200", `d-1","x":"y`))
	evs = h.out.events(t)
	if len(evs) != 2 || evs[0]["delivery_id"] != nil || evs[1]["delivery_id"] != nil {
		t.Fatalf("events %v", evs)
	}
	// Garbage and records without an allow event write nothing.
	l.Line([]byte(`not json`))
	l.Line([]byte(`{"src":"delivery","type":"TcpUpstreamConnected","event":"{}"}`))
	l.Line([]byte(`{"src":"extproc_unavailable"}`))
	if evs := h.out.events(t); len(evs) != 0 {
		t.Fatalf("events %v", evs)
	}
}

// countingCluster counts every read of the watch caches.
type countingCluster struct {
	Cluster
	n int
}

func (c *countingCluster) Ready() error { c.n++; return c.Cluster.Ready() }
func (c *countingCluster) Pod(ns, name string) *corev1.Pod {
	c.n++
	return c.Cluster.Pod(ns, name)
}
func (c *countingCluster) PodsByClaimName(ns, claim string) []*corev1.Pod {
	c.n++
	return c.Cluster.PodsByClaimName(ns, claim)
}
func (c *countingCluster) Sandbox(ns, name string) *metav1.ObjectMeta {
	c.n++
	return c.Cluster.Sandbox(ns, name)
}
func (c *countingCluster) NodeAddress(name string) (netip.Addr, bool) {
	c.n++
	return c.Cluster.NodeAddress(name)
}

type countingPolicies struct {
	inner Policies
	n     int
}

func (p *countingPolicies) PoliciesReady() error { p.n++; return p.inner.PoliciesReady() }
func (p *countingPolicies) Policies(ns string) ([]*v1alpha1.IngressPolicy, error) {
	p.n++
	return p.inner.Policies(ns)
}

// host_unknown depends on the hostname's syntax alone. ParseHost is a
// pure function of the name and the domain; a refused hostname reads no
// cache, and the same name refuses the same with every cache down or empty.
func TestHostUnknownReadsNoClusterState(t *testing.T) {
	h := newHarness(t)
	cc, cp := &countingCluster{Cluster: h.c}, &countingPolicies{inner: h.pol}
	h.s.Cluster, h.s.Policies = cc, cp
	for _, host := range []string{"example.com", "8080-alice-1.research.other.internal", "08080-alice-1.research.sandboxes.internal",
		"8080-alice-1.x.y.research.sandboxes.internal", "alice-1.research.sandboxes.internal"} {
		h.refused(h.asService(h.request(host), runnerID), ReasonHostUnknown)
	}
	if cc.n != 0 || cp.n != 0 {
		t.Fatalf("host_unknown read the caches: cluster %d, policies %d", cc.n, cp.n)
	}
	h.c.ready, h.pol.ready = errFake, errFake
	h.c.pods, h.pol.list = nil, nil
	h.refused(h.asService(h.request("example.com"), runnerID), ReasonHostUnknown)
	if _, err := ParseHost(webHost, domain); err != nil {
		t.Fatal(err)
	}
}

// Every refusal between authentication and admission is the same
// response on the wire; the event keeps the precise reason.
func TestPreAdmissionRefusalsIdentical(t *testing.T) {
	h := newHarness(t)
	adopting := h.c.add("adopting", "sbx-a", "adopt-1", "claim-a", "", map[string]string{"boxe.dev/profile": "coding"}, 8080)
	delete(adopting.Labels, "agents.x-k8s.io/claim-uid")
	p := h.c.add("odd", "sbx-o", "", "", "", nil, 8080)
	p.Annotations["agents.x-k8s.io/claim-name"] = "odd-claim"
	h.c.add("gone", "sbx-g", "gone-1", "claim-g", "", map[string]string{"boxe.dev/profile": "coding"}, 8080)
	h.c.pods[teamNS+"/gone"].DeletionTimestamp = &metav1.Time{Time: h.now}
	h.c.add("plain", "sbx-p", "plain-1", "claim-p", "", map[string]string{"boxe.dev/profile": "plain"}, 8080)
	h.c.add("broken", "sbx-x", "broken-1", "claim-x", "", map[string]string{"boxe.dev/profile": "broken"}, 8080)
	h.pol.list = append(h.pol.list, &v1alpha1.IngressPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: teamNS, Name: "broken"},
		Spec: v1alpha1.IngressPolicySpec{
			SandboxSelector: v1alpha1.SandboxLabelSelector{MatchLabels: map[string]string{"boxe.dev/profile": "broken"}},
			Rules:           []v1alpha1.IngressRule{{Ports: []v1alpha1.Port{8080}}},
		},
	})
	svc := func(host string) req { return h.asService(h.request(host), runnerID) }
	cases := []struct {
		host   string
		reason Reason
	}{
		{"8080-nobody.research.sandboxes.internal", ReasonSandboxNotFound},
		{"8080-adopt-1.research.sandboxes.internal", ReasonSandboxNotClaimed},
		{"8080-odd-claim.research.sandboxes.internal", ReasonBindingAmbiguous},
		{"8080-gone-1.research.sandboxes.internal", ReasonPodNotActive},
		{"8080-plain-1.research.sandboxes.internal", ReasonNoIngressPolicy},
		{"9000-alice-1.research.sandboxes.internal", ReasonCallerNotAllowed},
		{"8080-broken-1.research.sandboxes.internal", ReasonIngressPolicyInvalid},
	}
	var want []byte
	for _, c := range cases {
		ev, im := h.refusedResponse(svc(c.host), c.reason)
		if ev["reason"] != string(c.reason) {
			t.Fatalf("%s: event reason %v", c.host, ev["reason"])
		}
		if im.GetStatus().GetCode() != 403 || WireReason(c.reason) != WireNotAllowed {
			t.Fatalf("%s: %v", c.host, im)
		}
		b, err := proto.MarshalOptions{Deterministic: true}.Marshal(im)
		if err != nil {
			t.Fatal(err)
		}
		if want == nil {
			want = b
		} else if !bytes.Equal(b, want) {
			t.Fatalf("%s (%s): response differs from %s's", c.host, c.reason, cases[0].reason)
		}
	}
	if len(notAllowed) != len(cases) {
		t.Fatalf("%d not_allowed reasons, %d tested", len(notAllowed), len(cases))
	}
	// After admission, the reasons stay distinct.
	for _, r := range []Reason{ReasonPortNotExposed, ReasonSandboxUnreachable, ReasonPolicyUnknown, ReasonIdentityStateUnknown, ReasonHostUnknown} {
		if WireReason(r) != string(r) {
			t.Fatalf("%s sent as %s", r, WireReason(r))
		}
	}
}

// With the policy cache down, an existing and a missing target get the
// same 503.
func TestPolicyUnknownIndependentOfTarget(t *testing.T) {
	h := newHarness(t)
	h.pol.ready = errFake
	svc := func(host string) req { return h.asService(h.request(host), runnerID) }
	_, a := h.refusedResponse(svc(webHost), ReasonPolicyUnknown)
	_, b := h.refusedResponse(svc("8080-nobody.research.sandboxes.internal"), ReasonPolicyUnknown)
	if a.GetStatus().GetCode() != 503 || !proto.Equal(a, b) {
		t.Fatalf("existing %v, missing %v", a, b)
	}
	// And the identity caches down: the same for both, too.
	h.c.ready = errFake
	_, a = h.refusedResponse(svc(webHost), ReasonIdentityStateUnknown)
	_, b = h.refusedResponse(svc("8080-nobody.research.sandboxes.internal"), ReasonIdentityStateUnknown)
	if !proto.Equal(a, b) {
		t.Fatalf("existing %v, missing %v", a, b)
	}
}

// A component certificate signed by the component CA's intermediate
// authenticates with the chain Envoy passes (leaf and intermediate) against
// the root alone, and not with the leaf alone.
func TestServiceCertificateFromIntermediate(t *testing.T) {
	h := newHarness(t)
	ca, err := localca.GenerateCA("component-test", localca.KeyTypeECDSAP256, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	h.s.Roots = ca.Roots
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	chain, err := ca.CreateCertificate(&x509.Certificate{
		SerialNumber: big.NewInt(9), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		URIs: []*url.URL{spiffeid.MustParse(runnerID).URL()}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, BasicConstraintsValid: true,
	}, &key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	r := h.request(webHost)
	r.attrs[AttrPeerCert] = peerAttr(&tls.Certificate{Certificate: chain})
	h.allowed(r)
	r = h.request(webHost)
	r.attrs[AttrPeerCert] = peerAttr(&tls.Certificate{Certificate: chain[:1]})
	h.refused(r, ReasonCertificateInvalid)
}
