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

// RunnerClaim is the channel-bound Sandbox identity asserted by boxe-runner
// over component mTLS on :8443.
type RunnerClaim struct {
	Namespace   string
	SandboxName string
	SandboxUID  string
	PodUID      string
	InstanceUID string
}

// ConnectRequest is one incoming CONNECT request on :8443.
type ConnectRequest struct {
	Method, Protocol, Authority, Path string
	// AuthHeader is the Proxy-Authorization header value ("Bearer <token>").
	AuthHeader string
	// Runner carries the channel-bound Sandbox identity asserted by boxe-runner.
	Runner RunnerClaim
	// SourceIP is the peer's IPv4 address from the TCP connection.
	SourceIP netip.Addr
	Now      time.Time
}

// Refusal is a refused CONNECT or DNS authentication check.
type Refusal struct {
	Status  int
	Reason  Reason
	Detail  string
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

// Authenticator verifies boxe-runner bearer tokens against TokenReview and
// live Kubernetes state (freshness, runner Pod UID/node, node-authorizer check
// that the claimed Anchor Pod is scheduled on the runner's node, non-system
// namespace, Bound binding, and effective EgressPolicy).
type Authenticator struct {
	TrustDomain          string
	RunnerNamespace      string
	RunnerServiceAccount string
	Reviewer             TokenReviewer
	Cluster              Cluster
	Policies             Policies
}

func (a *Authenticator) runnerNS() string {
	if a.RunnerNamespace != "" {
		return a.RunnerNamespace
	}
	return "boxe-system"
}

func (a *Authenticator) runnerSA() string {
	if a.RunnerServiceAccount != "" {
		return a.RunnerServiceAccount
	}
	return "boxe-runner"
}

// AuthenticateSandbox verifies the runner's node-bound bearer token and binds
// the claimed Sandbox Anchor Pod to the runner's node and live Kubernetes
// state. Used for both CONNECT and POST /dns-query.
func (a *Authenticator) AuthenticateSandbox(ctx context.Context, authHeader string, claim RunnerClaim) (*AuthenticatedSandbox, *Refusal) {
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
	if tok.Namespace != a.runnerNS() || tok.ServiceAccount != a.runnerSA() {
		return nil, &Refusal{Status: 403, Reason: ReasonTokenInvalid, Detail: "bearer token is not from boxe-runner"}
	}

	runnerPod, ok := a.Cluster.Pod(tok.Namespace, tok.PodName)
	if !ok {
		return nil, &Refusal{Status: 403, Reason: ReasonPodNotFound, Detail: "runner pod not found"}
	}
	if string(runnerPod.UID) != tok.PodUID {
		return nil, &Refusal{Status: 403, Reason: ReasonPodUIDMismatch, Detail: "runner pod UID mismatch"}
	}
	if runnerPod.DeletionTimestamp != nil || runnerPod.Status.Phase != corev1.PodRunning {
		return nil, &Refusal{Status: 403, Reason: ReasonPodNotActive, Detail: "runner pod not active"}
	}
	runnerNode := runnerPod.Spec.NodeName
	if runnerNode == "" {
		return nil, &Refusal{Status: 403, Reason: ReasonNodeMismatch, Detail: "runner pod has no scheduled node"}
	}
	if tok.NodeName != "" && tok.NodeName != runnerNode {
		return nil, &Refusal{Status: 403, Reason: ReasonNodeMismatch, Detail: "token node-name does not match runner pod node"}
	}

	if claim.Namespace == "" || claim.SandboxName == "" || claim.SandboxUID == "" || claim.PodUID == "" {
		return nil, &Refusal{Status: 403, Reason: ReasonTokenInvalid, Detail: "incomplete runner channel identity headers"}
	}
	pod, ok := a.Cluster.PodByUID(claim.PodUID)
	if !ok || pod.Namespace != claim.Namespace {
		return nil, &Refusal{Status: 403, Reason: ReasonPodNotFound}
	}
	if pod.DeletionTimestamp != nil || (pod.Status.Phase != corev1.PodRunning && pod.Status.Phase != corev1.PodPending) {
		return nil, &Refusal{Status: 403, Reason: ReasonPodNotActive}
	}
	if pod.Spec.NodeName == "" || pod.Spec.NodeName != runnerNode {
		return nil, &Refusal{Status: 403, Reason: ReasonNodeMismatch, Detail: "sandbox pod is not scheduled on runner node"}
	}
	if sandboxpod.InSystemNamespace(pod) {
		return nil, &Refusal{Status: 403, Reason: ReasonSandboxInSystemNamespace}
	}

	var sbx *metav1.ObjectMeta
	if sbxName := sandboxbinding.SandboxName(pod); sbxName != "" {
		sbx, _ = a.Cluster.Sandbox(pod.Namespace, sbxName)
	}
	b := sandboxbinding.Compute(pod, sbx, a.TrustDomain)
	switch b.State {
	case sandboxbinding.Bound:
	case sandboxbinding.Ambiguous:
		return nil, &Refusal{Status: 403, Reason: ReasonBindingAmbiguous}
	default:
		return nil, &Refusal{Status: 403, Reason: ReasonSandboxNotFound}
	}
	if b.SandboxName != claim.SandboxName || string(b.SandboxUID) != claim.SandboxUID {
		return nil, &Refusal{Status: 403, Reason: ReasonSandboxNotFound}
	}
	es := sandboxOf(b)
	if claim.InstanceUID != "" {
		es.InstanceUID = guestName(claim.InstanceUID)
	}
	return &AuthenticatedSandbox{
		Binding:  b,
		Sandbox:  es,
		Identity: b.SPIFFEID + " " + string(b.SandboxUID) + " " + string(b.PodUID),
	}, nil
}

// Authenticate decides one CONNECT request.
func (a *Authenticator) Authenticate(ctx context.Context, r ConnectRequest) (*Accepted, *Refusal) {
	port, ok := parseConnect(r)
	if !ok {
		return nil, &Refusal{Status: 400, Reason: ReasonConnectMalformed}
	}
	as, ref := a.AuthenticateSandbox(ctx, r.AuthHeader, r.Runner)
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
