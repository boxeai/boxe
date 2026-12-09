package egress

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/boxeai/boxe/internal/policy"
	"github.com/boxeai/boxe/internal/sandboxbinding"
	"github.com/boxeai/boxe/internal/sandboxpod"
)

// Cluster is the gateway's view of Pods and Sandboxes: watch caches
// (internal/egress Watcher), never a direct API call per request.
type Cluster interface {
	// Ready is nil when the Pod and Sandbox caches are synced, fresh, and
	// their list and watch calls are not failing.
	Ready() error
	Sandbox(namespace, name string) (*metav1.ObjectMeta, bool)
	Pod(namespace, name string) (*corev1.Pod, bool)
	PodByUID(uid string) (*corev1.Pod, bool)
}

// Policies computes a Sandbox's effective Egress Policy.
type Policies interface {
	// Policy returns the compiled policy of the Sandbox in namespace with
	// the given selection labels, or an error when it cannot be determined
	// (the EgressPolicy cache is not synced, stale, or failing).
	Policy(namespace string, labels map[string]string) (*policy.Policy, error)
}

// ErrPolicyUnknown: the effective policy cannot be determined.
var ErrPolicyUnknown = errors.New("egress policy unknown")

// ConnectRequest is one incoming CONNECT request on :8443.
type ConnectRequest struct {
	Method, Protocol, Authority, Path string
	// AuthHeader is the Proxy-Authorization header value ("Bearer <token>").
	AuthHeader string
	// SourceIP is the peer's IPv4 address from the TCP connection.
	SourceIP netip.Addr
	Now      time.Time
}

// Refusal is a refused CONNECT or DNS authentication check.
type Refusal struct {
	Status  int
	Reason  Reason
	Detail  string
	Peer    *EventPeer
	Sandbox *EventSandbox
}

// AuthenticatedSandbox is the verified Sandbox identity from a bearer token
// and live Kubernetes state (shared by CONNECT and POST /dns-query).
type AuthenticatedSandbox struct {
	Binding  sandboxbinding.Binding
	Sandbox  EventSandbox
	Identity string // "<spiffeID> <sandboxUID> <podUID>"
}

// Accepted is an authenticated and policy-selected CONNECT tunnel.
type Accepted struct {
	Binding  sandboxbinding.Binding
	Sandbox  EventSandbox
	Policy   *policy.Policy
	Port     uint16
	Identity string // "<spiffeID> <sandboxUID> <podUID>"
}

// Authenticator verifies Sandbox pod bearer tokens against TokenReview and
// live Kubernetes state (freshness, pod UID, phase, source IP, RuntimeClass,
// non-system namespace, Claimed binding, and effective EgressPolicy).
type Authenticator struct {
	TrustDomain           string
	AllowedRuntimeClasses []string
	Reviewer              TokenReviewer
	Cluster               Cluster
	Policies              Policies
}

// AuthenticateSandbox verifies the bearer token and binds it to the live
// Sandbox pod and source IP. Used for both CONNECT and POST /dns-query.
func (a *Authenticator) AuthenticateSandbox(ctx context.Context, authHeader string, sourceIP netip.Addr) (*AuthenticatedSandbox, *Refusal) {
	token, ok := parseBearer(authHeader)
	if !ok {
		return nil, &Refusal{Status: 403, Reason: ReasonTokenInvalid, Detail: "missing or malformed bearer token"}
	}
	if err := a.Cluster.Ready(); err != nil {
		return nil, &Refusal{Status: 503, Reason: ReasonIdentityStateUnknown, Detail: err.Error()}
	}
	if a.Reviewer == nil {
		return nil, &Refusal{Status: 503, Reason: ReasonIdentityStateUnknown, Detail: "token reviewer not configured"}
	}
	tok, err := a.Reviewer.Review(ctx, token)
	if err != nil {
		if errors.Is(err, ErrTokenInvalid) {
			return nil, &Refusal{Status: 403, Reason: ReasonTokenInvalid, Detail: err.Error()}
		}
		return nil, &Refusal{Status: 503, Reason: ReasonIdentityStateUnknown, Detail: err.Error()}
	}

	pod, ok := a.Cluster.Pod(tok.Namespace, tok.PodName)
	if !ok {
		return nil, &Refusal{Status: 403, Reason: ReasonPodNotFound}
	}
	if string(pod.UID) != tok.PodUID {
		return nil, &Refusal{Status: 403, Reason: ReasonPodUIDMismatch}
	}
	if pod.DeletionTimestamp != nil || (pod.Status.Phase != corev1.PodRunning && pod.Status.Phase != corev1.PodPending) {
		return nil, &Refusal{Status: 403, Reason: ReasonPodNotActive}
	}
	podIP, err := netip.ParseAddr(pod.Status.PodIP)
	if err != nil || !podIP.Is4() || !sourceIP.IsValid() || sourceIP.Unmap() != podIP.Unmap() {
		return nil, &Refusal{Status: 403, Reason: ReasonSourceIPMismatch, Detail: "source IP does not match pod status.podIP"}
	}
	if !sandboxpod.RuntimeClassAllowed(pod, a.AllowedRuntimeClasses) {
		return nil, &Refusal{Status: 403, Reason: ReasonRuntimeClassNotAllowed}
	}
	if sandboxpod.InSystemNamespace(pod) {
		return nil, &Refusal{Status: 403, Reason: ReasonSandboxInSystemNamespace}
	}

	sbxName := sandboxbinding.SandboxName(pod)
	if sbxName == "" {
		return nil, &Refusal{Status: 403, Reason: ReasonSandboxNotFound}
	}
	sbx, ok := a.Cluster.Sandbox(pod.Namespace, sbxName)
	if !ok {
		return nil, &Refusal{Status: 403, Reason: ReasonSandboxNotFound}
	}
	b := sandboxbinding.Compute(pod, sbx, a.TrustDomain)
	switch b.State {
	case sandboxbinding.Claimed:
	case sandboxbinding.Unclaimed:
		return nil, &Refusal{Status: 403, Reason: ReasonSandboxNotClaimed}
	case sandboxbinding.Ambiguous:
		return nil, &Refusal{Status: 403, Reason: ReasonBindingAmbiguous}
	default:
		return nil, &Refusal{Status: 403, Reason: ReasonSandboxNotFound}
	}
	return &AuthenticatedSandbox{
		Binding:  b,
		Sandbox:  sandboxOf(b),
		Identity: b.SPIFFEID + " " + string(b.SandboxUID) + " " + string(b.PodUID),
	}, nil
}

// Authenticate decides one CONNECT request.
func (a *Authenticator) Authenticate(ctx context.Context, r ConnectRequest) (*Accepted, *Refusal) {
	port, ok := parseConnect(r)
	if !ok {
		return nil, &Refusal{Status: 400, Reason: ReasonConnectMalformed}
	}
	as, ref := a.AuthenticateSandbox(ctx, r.AuthHeader, r.SourceIP)
	if ref != nil {
		return nil, ref
	}
	p, err := a.Policies.Policy(as.Binding.Namespace, as.Binding.SelectionLabels)
	if err != nil {
		sbx := as.Sandbox
		return nil, &Refusal{Status: 503, Reason: ReasonPolicyUnknown, Detail: err.Error(), Sandbox: &sbx}
	}
	if !p.Selected() {
		sbx := as.Sandbox
		return nil, &Refusal{Status: 403, Reason: ReasonNoEgressPolicy, Sandbox: &sbx}
	}
	return &Accepted{
		Binding:  as.Binding,
		Sandbox:  as.Sandbox,
		Policy:   p,
		Port:     port,
		Identity: as.Identity,
	}, nil
}

func parseBearer(h string) (string, bool) {
	if len(h) < len("Bearer ")+1 {
		return "", false
	}
	if !strings.EqualFold(h[:len("Bearer ")], "Bearer ") {
		return "", false
	}
	tok := strings.TrimSpace(h[len("Bearer "):])
	if tok == "" || strings.ContainsAny(tok, " \t\r\n") {
		return "", false
	}
	return tok, true
}

func sandboxOf(b sandboxbinding.Binding) EventSandbox {
	return EventSandbox{
		SPIFFEID: b.SPIFFEID, Namespace: b.Namespace, Name: b.IdentityName,
		SandboxName: b.SandboxName, SandboxUID: string(b.SandboxUID), PodUID: string(b.PodUID),
		ClaimUID: string(b.ClaimUID),
	}
}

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
