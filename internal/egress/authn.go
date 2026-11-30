package egress

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/samueltorres/boxe/internal/policy"
	"github.com/samueltorres/boxe/internal/sandboxbinding"
	"github.com/samueltorres/boxe/internal/sandboxcert"
)

// Cluster is the gateway's view of Pods and Sandboxes: watch caches
// (internal/egress Watcher), never a direct API call per request.
type Cluster interface {
	// Ready is nil when the Pod and Sandbox caches are synced and their
	// list and watch calls are not failing (tunnel step 4).
	Ready() error
	Sandbox(namespace, name string) (*metav1.ObjectMeta, bool)
	Pod(namespace, name string) (*corev1.Pod, bool)
	PodByUID(uid string) (*corev1.Pod, bool)
}

// Policies computes a Sandbox's effective Egress Policy.
type Policies interface {
	// Policy returns the compiled policy of the Sandbox in namespace with
	// the given selection labels, or an error when it cannot be determined
	// (the EgressPolicy cache is not synced or failing).
	Policy(namespace string, labels map[string]string) (*policy.Policy, error)
}

// ErrPolicyUnknown: the effective policy cannot be determined.
var ErrPolicyUnknown = errors.New("egress policy unknown")

// ConnectRequest is what the CONNECT leg's ext_proc sees.
type ConnectRequest struct {
	Method, Protocol, Authority, Path string
	// PeerCert is Envoy's %DOWNSTREAM_PEER_CERT%: the verified leaf as
	// URL-encoded PEM.
	PeerCert string
	Now      time.Time
}

// Refusal is a refused CONNECT: the status, the contract's reason, and what
// the certificate claimed (for steps 2 to 11) or the authenticated Sandbox
// (steps 12 and 13).
type Refusal struct {
	Status  int
	Reason  Reason
	Detail  string
	Peer    *EventPeer
	Sandbox *EventSandbox
}

// Accepted is an authenticated tunnel.
type Accepted struct {
	Binding  sandboxbinding.Binding
	Sandbox  EventSandbox
	Policy   *policy.Policy
	Port     uint16
	Identity string // "<spiffeID> <sandboxUID> <podUID>"
}

// Authenticator runs tunnel steps 2 to 13 of
// docs/dev/contracts/tunnel-to-gateway.md, in order; the first failure decides.
// Step 1 (the chain against the Sandbox trust bundle, and its validity at
// the handshake) is Envoy's.
type Authenticator struct {
	TrustDomain string
	Cluster     Cluster
	Policies    Policies
}

// Authenticate decides one CONNECT.
func (a *Authenticator) Authenticate(r ConnectRequest) (*Accepted, *Refusal) {
	leaf, peer := parsePeer(r.PeerCert)

	// Step 2.
	port, ok := parseConnect(r)
	if !ok {
		return nil, &Refusal{Status: 400, Reason: ReasonConnectMalformed, Peer: peer}
	}
	// Step 3.
	if leaf == nil {
		return nil, &Refusal{Status: 403, Reason: ReasonCertificateInvalid, Detail: "no peer certificate", Peer: peer}
	}
	v, err := sandboxcert.VerifyLeaf(leaf, a.TrustDomain)
	if err == nil && (r.Now.Before(leaf.NotBefore) || r.Now.After(leaf.NotAfter)) {
		err = errors.New("certificate is not valid now")
	}
	if err != nil {
		return nil, &Refusal{Status: 403, Reason: ReasonCertificateInvalid, Detail: err.Error(), Peer: peer}
	}
	id := v.Identity
	// Step 4.
	if err := a.Cluster.Ready(); err != nil {
		return nil, &Refusal{Status: 503, Reason: ReasonIdentityStateUnknown, Detail: err.Error(), Peer: peer}
	}
	// Steps 5 and 6.
	sbx, ok := a.Cluster.Sandbox(id.Namespace, id.SandboxName)
	if !ok {
		return nil, &Refusal{Status: 403, Reason: ReasonSandboxNotFound, Peer: peer}
	}
	if string(sbx.UID) != id.SandboxUID {
		return nil, &Refusal{Status: 403, Reason: ReasonSandboxUIDMismatch, Peer: peer}
	}
	// Steps 7, 8 and 9.
	pod, ok := a.Cluster.Pod(id.Namespace, id.SandboxName)
	if !ok {
		return nil, &Refusal{Status: 403, Reason: ReasonPodNotFound, Peer: peer}
	}
	if string(pod.UID) != id.PodUID {
		return nil, &Refusal{Status: 403, Reason: ReasonPodUIDMismatch, Peer: peer}
	}
	if pod.DeletionTimestamp != nil {
		return nil, &Refusal{Status: 403, Reason: ReasonPodNotActive, Peer: peer}
	}
	// Step 10.
	b := sandboxbinding.Compute(pod, sbx, a.TrustDomain)
	switch b.State {
	case sandboxbinding.Claimed, sandboxbinding.Direct:
	case sandboxbinding.Unclaimed:
		return nil, &Refusal{Status: 403, Reason: ReasonSandboxNotClaimed, Peer: peer}
	case sandboxbinding.Ambiguous:
		return nil, &Refusal{Status: 403, Reason: ReasonBindingAmbiguous, Peer: peer}
	default:
		return nil, &Refusal{Status: 403, Reason: ReasonSandboxNotFound, Peer: peer}
	}
	// Step 11. The UIDs were compared above; the binding derives the rest
	// from the same objects, so it must agree with the certificate exactly.
	if b.ClaimName != id.ClaimName || string(b.ClaimUID) != id.ClaimUID ||
		string(b.SandboxUID) != id.SandboxUID || string(b.PodUID) != id.PodUID || b.SPIFFEID != v.SPIFFEID.String() {
		return nil, &Refusal{Status: 403, Reason: ReasonClaimMismatch, Peer: peer}
	}
	sandbox := sandboxOf(b)
	// Step 12.
	p, err := a.Policies.Policy(b.Namespace, b.SelectionLabels)
	if err != nil {
		return nil, &Refusal{Status: 503, Reason: ReasonPolicyUnknown, Detail: err.Error(), Sandbox: &sandbox}
	}
	// Step 13.
	if !p.Selected() {
		return nil, &Refusal{Status: 403, Reason: ReasonNoEgressPolicy, Sandbox: &sandbox}
	}
	return &Accepted{
		Binding: b, Sandbox: sandbox, Policy: p, Port: port,
		Identity: b.SPIFFEID + " " + string(b.SandboxUID) + " " + string(b.PodUID),
	}, nil
}

func sandboxOf(b sandboxbinding.Binding) EventSandbox {
	return EventSandbox{
		SPIFFEID: b.SPIFFEID, Namespace: b.Namespace, Name: b.IdentityName,
		SandboxName: b.SandboxName, SandboxUID: string(b.SandboxUID), PodUID: string(b.PodUID),
		ClaimUID: string(b.ClaimUID),
	}
}

// parseConnect is tunnel step 2: a classic CONNECT (no :protocol or :path)
// to an IPv4 a.b.c.d:port with port 1-65535, both spelled canonically. It
// returns the port. :scheme is not checked: Envoy fills it in itself before
// the ext_proc sees the headers (and its HTTP/2 codec refuses a client's
// CONNECT that carries one).
func parseConnect(r ConnectRequest) (uint16, bool) {
	if r.Method != "CONNECT" || r.Protocol != "" || r.Path != "" {
		return 0, false
	}
	return parseAuthority(r.Authority)
}

func parseAuthority(authority string) (uint16, bool) {
	host, portStr, err := net.SplitHostPort(authority)
	if err != nil {
		return 0, false
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.Is4() || addr.String() != host {
		return 0, false
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 || strconv.FormatUint(port, 10) != portStr {
		return 0, false
	}
	return uint16(port), true
}

// parsePeer decodes %DOWNSTREAM_PEER_CERT% and the unverified claims the
// decision event records for refusals.
func parsePeer(encoded string) (*x509.Certificate, *EventPeer) {
	if encoded == "" {
		return nil, nil
	}
	pemText, err := url.PathUnescape(encoded)
	if err != nil {
		return nil, nil
	}
	block, rest := pem.Decode([]byte(pemText))
	if block == nil || block.Type != "CERTIFICATE" || len(rest) > 0 && len(trimSpace(rest)) > 0 {
		return nil, nil
	}
	sum := sha256.Sum256(block.Bytes)
	peer := &EventPeer{CertSHA256: hex.EncodeToString(sum[:])}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, peer
	}
	if len(cert.URIs) > 0 {
		peer.URISAN = guestName(cert.URIs[0].String())
	}
	return cert, peer
}

func trimSpace(b []byte) []byte {
	for len(b) > 0 && (b[0] == '\n' || b[0] == '\r' || b[0] == ' ' || b[0] == '\t') {
		b = b[1:]
	}
	return b
}
