// Package nodeagent is boxe-node's discovery and enforcement loop: it turns
// the pods on its node and their Sandboxes into the enforce rule set and the
// per-Sandbox registrations of docs/dev/contracts/node-listeners.md.
package nodeagent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/boxeai/boxe/internal/enforce"
	"github.com/boxeai/boxe/internal/sandboxbinding"
	"github.com/boxeai/boxe/internal/sandboxpod"
)

// Registration is what the Tunnel and DNS relay get for one Sandbox pod,
// keyed by pod UID (docs/dev/contracts/node-listeners.md).
type Registration struct {
	Interface  string
	PodIP      netip.Addr
	Binding    sandboxbinding.Binding
	TunnelPort uint16
	DNSPort    uint16
}

// PodUID is the registration's key.
func (r Registration) PodUID() string { return string(r.Binding.PodUID) }

// Interface is a resolved host-side pod interface. Index tells a recycled
// name apart from the link it was resolved to.
type Interface struct {
	Name  string
	Index int
}

// Table is the nftables rule set (enforce.Table on Linux).
type Table interface {
	// Read returns the table's state. On an error it still reports
	// whether the table exists and is owned by another process, when it
	// got that far.
	Read() (enforce.Current, error)
	Apply(cur enforce.Current, to enforce.Elements) error
	Delete() error
}

// Resolver finds a pod's host-side interface.
type Resolver interface {
	// Resolve finds the interface from the pod's network namespace.
	Resolve(ctx context.Context, pod *corev1.Pod) (Interface, error)
	// Valid reports whether the interface still exists as the same link.
	Valid(Interface) bool
}

// Health checks the node's own connectivity.
type Health interface {
	Check(ctx context.Context) error
}

// Taint is the node's startup taint, boxe.dev/not-enforcing:NoSchedule:
// present while the node's rule set is not known to be
// enforcing, so that no Sandbox is scheduled there.
type Taint interface {
	// Present reports whether the node carries the taint.
	Present(ctx context.Context) (bool, error)
	// Add puts the taint on the node; a no-op if it is there.
	Add(ctx context.Context) error
	// Remove takes it off; a no-op if it is not there.
	Remove(ctx context.Context) error
}

// Guard finds and contains the hooks that let a pod's packets skip the
// table (enforce.LinkGuard on Linux).
type Guard interface {
	// Scan reports the bypasses on every pod veth whose name skip does not
	// claim, and lists those veths.
	Scan(skip func(name string) bool) (pods []string, found []enforce.Bypass, err error)
	// Quarantine sets a pod veth down, marked as boxe-node's.
	Quarantine(name string) error
	// Release sets an interface Quarantine set down up again and puts its
	// routes back. Routes it did not save itself (boxe-node restarted) are
	// put back only when they are host routes to an address podIP accepts:
	// it reports the others in an *enforce.RoutesRefusedError, after
	// releasing the interface.
	Release(name string, podIP func(netip.Addr) bool) error
	// Quarantined lists the interfaces Quarantine set down.
	Quarantined() ([]string, error)
	// DetachHeads takes boxe's own TCX programs off the named interfaces:
	// those the standing drop does not cover (exempt pods, uplinks), where
	// the to-Guest check would drop every packet, since the output chain
	// stamps none for them.
	DetachHeads(names []string) error
}

// Listeners are the registrations' consumers (Tunnel, DNS relay). Remove is
// called before the rules of a removed registration go, Add after the rules
// of a new one are installed. Add is also called again, with the same
// interface and ports, when a registration's binding fields change.
type Listeners interface {
	Add(Registration)
	Remove(Registration)
}

// Source is the informer caches.
type Source interface {
	// Pods lists the pods on this node.
	Pods() []*corev1.Pod
	// Sandbox returns a Sandbox's metadata, or nil if it does not exist.
	Sandbox(namespace, name string) *metav1.ObjectMeta
}

// Config is the agent's static configuration.
type Config struct {
	NodeName    string
	TrustDomain string
	// ExemptNamespaces: non-Sandbox pods in these namespaces keep full
	// connectivity.
	ExemptNamespaces []string
	// NodeInterfaces are added to the uplinks found from the routes.
	NodeInterfaces []string
	// SandboxRuntimeClasses: the install's sandboxRuntimeClasses. A
	// Sandbox pod on any other RuntimeClass, or none, is not registered:
	// the standing drop applies and it gets no Tunnel or certificate. Empty
	// registers no Sandbox at all.
	SandboxRuntimeClasses []string
	// PrivilegedSafe reports whether a privileged container under this
	// RuntimeClass sees only the Guest's own devices: the CRI runtime's
	// handler sets privileged_without_host_devices. A
	// privileged Sandbox pod is registered only when it says so; nil, false
	// or an error leave it unregistered (fail closed): the standing drop
	// applies and it gets no Tunnel or certificate.
	PrivilegedSafe func(ctx context.Context, runtimeClass string) (bool, error)
}

// Reconciler computes and applies the node's state. Not safe for concurrent
// use; one goroutine calls Reconcile.
type Reconciler struct {
	Config
	Table    Table
	Resolver Resolver
	Health   Health
	// Taint, if set, is added whenever the table is found missing or not as
	// built, or a pod interface has a bypass, and removed only after the
	// rule set is in place, no bypass is left and a health check passes.
	Taint Taint
	// Guard, if set, is run on every reconcile, before registrations are
	// handed out: a pod veth with a bypass is quarantined and the node
	// tainted until none is left.
	Guard Guard
	// CiliumDevices, if set, returns which of CiliumDeviceNames are links
	// in the node's network namespace. While any is, or it fails, the node
	// keeps its not-enforcing taint, unless CiliumHostRouting allows it.
	// The check ignores NodeInterfaces and exempt pods.
	CiliumDevices func() ([]string, error)
	// CiliumHostRouting, if set, is the install's statement that Cilium
	// runs on sandbox nodes with legacy host routing. It returns the mode
	// the node's cilium-agent reports. A node with Cilium's devices then
	// loses the taint while that is CiliumLegacy, and keeps it for any
	// other answer or an error. Cilium's own veths (CiliumOwnVeths) are
	// then outside the standing drop, the head programs and the scan, as
	// uplinks are.
	CiliumHostRouting func() (string, error)
	// Event, if set, records a Warning Event regarding the node.
	Event     func(ctx context.Context, reason, note string) error
	Metrics   *Metrics
	Listeners Listeners
	Source    Source
	// Uplinks returns the node's uplink interfaces (from the default routes).
	Uplinks func() ([]string, error)
	Ports   *Allocator
	Log     *slog.Logger
	Now     func() time.Time

	recovered bool
	regs      map[string]Registration
	ifaces    map[string]Interface // pod UID -> resolved interface
	// refusedRC: pod UIDs refused for their RuntimeClass, or as privileged
	// on a runtime that may expose the node's devices, at the last
	// reconcile, so the refusal is logged once per pod.
	refusedRC map[string]bool
	holdUntil time.Time
	backoff   time.Duration
	// bypassed: the findings of the last scan, so each is logged once.
	bypassed map[enforce.Bypass]bool
	// uplinks: the last uplinks Uplinks found, used while it fails.
	uplinks []string
	// cilium: the Cilium devices last reported in an Event, so each change
	// is reported once.
	cilium string
	// ciliumErr: the last failure looking for them, so each is logged once.
	ciliumErr string
	// detachErr: the last failure of DetachHeads, so each is logged once.
	detachErr string
}

// CiliumDeviceNames are devices Cilium creates in a node's network
// namespace. Cilium delivers to pods with BPF redirects from its tunnel and
// host devices, which skip the netfilter forward and output hooks boxe's
// inbound drop relies on, so it is not supported on sandbox nodes.
var CiliumDeviceNames = []string{"cilium_host", "cilium_net", "cilium_vxlan"}

// CiliumOwnVeths are the veths Cilium keeps in a node's network namespace
// for itself: its host device pair and its health endpoint's. They are no
// pod's, and Cilium's datapath runs on them.
var CiliumOwnVeths = []string{"cilium_host", "cilium_net", "lxc_health"}

// CiliumLegacy is the host-routing mode cilium-agent reports when it hands
// packets to the kernel's routing and never delivers to a pod by
// bpf_redirect_peer, which the to-Guest check cannot see.
const CiliumLegacy = "Legacy"

// ReasonCiliumNotSupported is the reason of the Event boxe-node records on
// its node when it finds Cilium's devices there.
const ReasonCiliumNotSupported = "CiliumNotSupported"

// Result says whether some pods could not be resolved yet, so the caller
// should retry soon.
type Result struct {
	Pending int
	// Changed: a transaction was committed.
	Changed bool
}

// ReasonRuntimeClassNotAllowed is the log reason for a Sandbox pod left
// unregistered because of its RuntimeClass.
const ReasonRuntimeClassNotAllowed = "runtime_class_not_allowed"

// ReasonSystemNamespace is the log reason for a Sandbox pod left
// unregistered because it is in kube-system or the install namespace.
const ReasonSystemNamespace = "system_namespace"

// ReasonPrivilegedHostDevices is the log reason for a privileged Sandbox
// pod left unregistered because its runtime handler is not known to set
// privileged_without_host_devices.
const ReasonPrivilegedHostDevices = "privileged_host_devices"

// ErrRolledBack: a change broke the node's connectivity and was undone.
var ErrRolledBack = errors.New("change broke node connectivity; rolled back")

// privilegedSafe asks PrivilegedSafe about pod's RuntimeClass, and logs a
// refusal once per pod.
func (r *Reconciler) privilegedSafe(ctx context.Context, pod *corev1.Pod) bool {
	var (
		ok  bool
		err error
	)
	if r.PrivilegedSafe != nil {
		ok, err = r.PrivilegedSafe(ctx, sandboxpod.RuntimeClass(pod))
	} else {
		err = errors.New("no check of privileged_without_host_devices configured")
	}
	if !ok && !r.refusedRC[string(pod.UID)] {
		r.Log.Error("Sandbox pod not registered: privileged, and its runtime is not known to set privileged_without_host_devices",
			"reason", ReasonPrivilegedHostDevices, "pod", podRef(pod), "runtimeClass", sandboxpod.RuntimeClass(pod), "err", err)
	}
	return ok
}

// candidate is one pod's wanted entry in the rule set.
type candidate struct {
	pod    *corev1.Pod
	b      sandboxbinding.Binding
	iface  Interface
	exempt bool
}

// Reconcile brings the rule set to the state the caches describe, in one
// transaction, and checks the node's connectivity around it.
func (r *Reconciler) Reconcile(ctx context.Context) (Result, error) {
	var res Result
	if r.regs == nil {
		r.regs, r.ifaces = map[string]Registration{}, map[string]Interface{}
	}
	now := time.Now
	if r.Now != nil {
		now = r.Now
	}
	if now().Before(r.holdUntil) {
		return res, fmt.Errorf("holding changes until %s after a rollback", r.holdUntil.Format(time.RFC3339))
	}

	// failed: what went wrong in a reconcile that went on regardless. The
	// node keeps its not-enforcing taint and the reconcile reports it.
	var failed []error
	cur, err := r.Table.Read()
	if err != nil {
		// Fail closed: a table that cannot be read is not known to
		// enforce. It is rebuilt whole (deleted first when Read found it),
		// with fresh ports if they were never recovered, and the guard
		// still runs.
		r.Log.Error("reading the rule set failed; node tainted, rebuilding the table", "exists", cur.Exists, "err", err)
		r.addTaintFor(ctx, "reading the rule set failed")
		cur = enforce.Current{Exists: cur.Exists, ForeignOwner: cur.ForeignOwner, Mismatch: "unreadable: " + err.Error()}
		failed = append(failed, fmt.Errorf("reading the rule set: %w", err))
	} else if !r.recovered {
		r.recover(cur)
	}
	if !cur.Exists || !cur.Current {
		// Before anything else: until the rule set is rebuilt and checked,
		// no Sandbox may be scheduled here. Enforcement does not wait for
		// the API server: a failure to taint is logged and the rebuild goes on.
		r.addTaint(ctx, cur)
	}

	uplinks, err := r.Uplinks()
	if err != nil {
		// Fail closed: taint, and go on with the uplinks last found, or
		// those in the table, so that enforcement and the guard keep up
		// with the pods. With none known, a pod veth cannot be told from
		// an uplink, so nothing is touched.
		r.addTaintFor(ctx, "finding the node's uplinks failed")
		uplinks = r.uplinks
		if uplinks == nil && cur.Elements != nil {
			uplinks = enforce.StateOf(cur.Elements).NodeInterfaces
		}
		if len(uplinks) == 0 {
			return res, errors.Join(append(failed, fmt.Errorf("finding the node's uplinks (none known; not touching the rule set): %w", err))...)
		}
		r.Log.Error("finding the node's uplinks failed; node tainted, keeping the last known ones", "uplinks", uplinks, "err", err)
		failed = append(failed, fmt.Errorf("finding the node's uplinks: %w", err))
	} else {
		r.uplinks = slices.Clone(uplinks)
	}
	uplinks = append(slices.Clone(uplinks), r.NodeInterfaces...)
	if r.CiliumHostRouting != nil {
		uplinks = append(uplinks, CiliumOwnVeths...)
	}
	if len(uplinks) == 0 {
		// Without the uplink named, the standing drop would cut the node off.
		return res, errors.New("no uplink interface found; not touching the rule set")
	}

	cands, pending := r.candidates(ctx, uplinks)
	res.Pending = pending

	desired := enforce.State{NodeInterfaces: uplinks}
	regs := map[string]Registration{}
	for _, c := range cands {
		if c.exempt {
			desired.Exempt = append(desired.Exempt, c.iface.Name)
			continue
		}
		p, err := r.Ports.Allocate(string(c.b.PodUID))
		if err != nil {
			r.Log.Error("no listener ports; pod left to the standing drop", "pod", podRef(c.pod), "err", err)
			continue
		}
		ip := netip.MustParseAddr(c.b.PodIP)
		desired.Sandboxes = append(desired.Sandboxes, enforce.Sandbox{
			Interface: c.iface.Name, PodUID: string(c.b.PodUID), PodIP: ip,
			TunnelPort: p.Tunnel, DNSPort: p.DNS,
		})
		regs[string(c.b.PodUID)] = Registration{Interface: c.iface.Name, PodIP: ip, Binding: c.b,
			TunnelPort: p.Tunnel, DNSPort: p.DNS}
	}
	desired.Normalize()
	if err := desired.Validate(); err != nil {
		return res, fmt.Errorf("computed an invalid state: %w", err)
	}
	g := r.guard(ctx, cur, desired)
	noCilium := r.checkCilium(ctx)

	// Listeners of registrations that go or change close before the rules change.
	for uid, old := range r.regs {
		if n, ok := regs[uid]; !ok || !sameSlot(old, n) {
			r.Listeners.Remove(old)
			delete(r.regs, uid)
		}
	}

	to := enforce.ElementsOf(desired)
	checked := false
	if !cur.Exists || !cur.Current || !enforce.Diff(cur.Elements, to).Empty() {
		if checked, err = r.apply(ctx, cur, to); err != nil {
			return res, errors.Join(append(failed, err)...)
		}
		res.Changed = true
		r.Log.Info("rule set applied", "sandboxes", len(desired.Sandboxes), "exempt", len(desired.Exempt),
			"uplinks", desired.NodeInterfaces)
	}
	r.backoff = 0

	// Free the ports of every pod no longer registered.
	for _, uid := range r.Ports.Pods() {
		if _, ok := regs[uid]; !ok {
			r.Ports.Release(uid)
		}
	}
	for uid, n := range regs {
		if old, ok := r.regs[uid]; !ok || !reflect.DeepEqual(old, n) {
			r.Listeners.Add(n)
		}
	}
	r.regs = regs
	rescanClean := true
	if g.scanned {
		rescanClean = r.release(ctx, g.bad, r.podIPs(regs))
	}
	if len(failed) > 0 {
		return res, errors.Join(failed...)
	}
	if g.clean() && rescanClean && noCilium {
		r.removeTaint(ctx, checked)
	}
	return res, nil
}

// podIPs returns which addresses a released interface may get its host
// routes back to: those of the pods on this node, but not an address
// registered to another interface.
func (r *Reconciler) podIPs(regs map[string]Registration) func(name string) func(netip.Addr) bool {
	owner := map[netip.Addr]string{}
	for _, reg := range regs {
		owner[reg.PodIP] = reg.Interface
	}
	ips := map[netip.Addr]bool{}
	for _, pod := range r.Source.Pods() {
		if pod.Spec.HostNetwork || pod.Spec.NodeName != r.NodeName {
			continue
		}
		for _, s := range append([]corev1.PodIP{{IP: pod.Status.PodIP}}, pod.Status.PodIPs...) {
			if a, err := netip.ParseAddr(s.IP); err == nil {
				ips[a.Unmap()] = true
			}
		}
	}
	return func(name string) func(netip.Addr) bool {
		return func(a netip.Addr) bool {
			if o, ok := owner[a]; ok {
				return o == name
			}
			return ips[a]
		}
	}
}

// guardResult is what guard found.
type guardResult struct {
	// scanned: the scan worked and the table is not held by another
	// process, so a quarantined interface not in bad may be released.
	scanned bool
	// bad: the interfaces with a bypass, quarantined.
	bad map[string]bool
}

// clean: the node may lose its not-enforcing taint.
func (g guardResult) clean() bool { return g.scanned && len(g.bad) == 0 }

// guard scans the pod veths the standing drop covers (all but the uplinks
// and exempt pods) for bypasses and quarantines each veth that has one. A
// table owned by another process cannot be rebuilt, so then every such veth
// is quarantined. While the node is not clean (a bypass, a failed scan, a
// foreign owner) it keeps its not-enforcing taint.
func (r *Reconciler) guard(ctx context.Context, cur enforce.Current, desired enforce.State) guardResult {
	if r.Guard == nil {
		return guardResult{scanned: true}
	}
	skip := map[string]bool{}
	for _, n := range desired.NodeInterfaces {
		skip[n] = true
	}
	for _, n := range desired.Exempt {
		skip[n] = true
	}
	// A system pod's veth may have got boxe's programs before boxe-node
	// knew whose it was. Nothing is stamped for it, so the to-Guest check
	// would keep everything from the pod.
	if err := r.Guard.DetachHeads(append(slices.Clone(desired.NodeInterfaces), desired.Exempt...)); err != nil {
		if err.Error() != r.detachErr {
			r.Log.Error("detaching boxe's TCX programs from an exempt or uplink interface failed; it may receive nothing", "err", err)
			r.detachErr = err.Error()
		}
	} else {
		r.detachErr = ""
	}
	pods, found, err := r.Guard.Scan(func(n string) bool { return skip[n] })
	if err != nil {
		r.Log.Error("scanning pod interfaces for bypasses failed; node tainted, no quarantine released", "err", err)
		r.addTaintFor(ctx, "bypass scan failed")
		r.observe(-1)
		return guardResult{}
	}
	if cur.ForeignOwner {
		r.Log.Error("table inet boxe is owned by another process and cannot be rebuilt; quarantining every pod interface",
			"mismatch", cur.Mismatch, "interfaces", pods)
		for _, p := range pods {
			found = append(found, enforce.Bypass{Interface: p, What: "table inet boxe owned by another process"})
		}
	}
	seen := map[enforce.Bypass]bool{}
	for _, b := range found {
		seen[b] = true
		if !r.bypassed[b] {
			r.Log.Error("bypass of the rule set on a pod interface; quarantining it", "interface", b.Interface, "bypass", b.What)
		}
	}
	r.bypassed = seen
	bad := map[string]bool{}
	for _, b := range found {
		if bad[b.Interface] {
			continue
		}
		bad[b.Interface] = true
		if err := r.Guard.Quarantine(b.Interface); err != nil {
			r.Log.Error("quarantining a pod interface failed", "interface", b.Interface, "err", err)
		}
	}
	r.observe(len(found))
	if len(found) > 0 {
		r.addTaintFor(ctx, "bypass on a pod interface")
	}
	return guardResult{scanned: !cur.ForeignOwner, bad: bad}
}

// checkCilium keeps the node tainted while Cilium's devices are on it, or
// while it cannot tell, and records an Event each time the set found
// changes. It changes no rule and no interface. It reports whether the node
// is free of them.
func (r *Reconciler) checkCilium(ctx context.Context) bool {
	if r.CiliumDevices == nil {
		return true
	}
	found, err := r.CiliumDevices()
	if err != nil {
		if err.Error() != r.ciliumErr {
			r.Log.Error("looking for Cilium's devices failed; node kept tainted until it works", "err", err)
			r.ciliumErr = err.Error()
		}
		r.addTaintFor(ctx, "looking for Cilium's devices failed")
		return false
	}
	if r.ciliumErr != "" {
		r.Log.Info("looking for Cilium's devices works again")
		r.ciliumErr = ""
	}
	if len(found) == 0 {
		if r.cilium != "" {
			r.Log.Info("Cilium's devices gone from the node", "devices", r.cilium)
			r.cilium = ""
		}
		return true
	}
	key := strings.Join(found, ",")
	note := fmt.Sprintf("Cilium is not supported on sandbox nodes: found %s. Node kept tainted %s; no Sandbox is scheduled here.",
		key, NotEnforcingTaint.Key)
	if r.CiliumHostRouting != nil {
		mode, err := r.CiliumHostRouting()
		if err == nil && mode == CiliumLegacy {
			if r.cilium != "" {
				r.Log.Info("cilium-agent reports legacy host routing; Cilium no longer keeps the node tainted")
				r.cilium = ""
			}
			return true
		}
		// Fail closed: another mode, or no answer, may be the peer
		// redirect.
		if err != nil {
			mode = "unknown (" + err.Error() + ")"
		}
		key += "; host routing " + mode
		note = fmt.Sprintf("Cilium on sandbox nodes needs legacy host routing, and cilium-agent reports host routing %s (found %s). Node kept tainted %s; no Sandbox is scheduled here.",
			mode, strings.Join(found, ","), NotEnforcingTaint.Key)
	}
	r.addTaintFor(ctx, "Cilium's devices on the node")
	if key == r.cilium {
		return false
	}
	r.Log.Error("Cilium's devices on the node, and Cilium is not supported as it runs there; node kept tainted not-enforcing",
		"devices", found, "note", note)
	if r.Event != nil {
		if err := r.Event(ctx, ReasonCiliumNotSupported, note); err != nil {
			// Tried again on the next reconcile.
			r.Log.Error("recording the Cilium Event on the node failed", "err", err)
			return false
		}
	}
	r.cilium = key
	return false
}

// release sets up again every interface quarantined earlier whose bypass is
// gone: called after a scan that worked, once the rule set is in place.
// Since the rule set was applied and checked after that scan, each
// interface is scanned again just before it is released, and stays
// quarantined if that scan fails or finds a bypass. It reports whether
// no such rescan failed or found one.
func (r *Reconciler) release(ctx context.Context, bad map[string]bool, podIPs func(string) func(netip.Addr) bool) bool {
	if r.Guard == nil {
		return true
	}
	q, err := r.Guard.Quarantined()
	if err != nil {
		r.Log.Error("listing quarantined interfaces", "err", err)
		return false
	}
	clean := true
	for _, n := range q {
		if bad[n] {
			continue
		}
		_, found, err := r.Guard.Scan(func(name string) bool { return name != n })
		if err != nil || len(found) > 0 {
			clean = false
			r.Log.Error("pod interface not released from quarantine: its rescan failed or found a bypass",
				"interface", n, "bypasses", found, "err", err)
			r.addTaintFor(ctx, "bypass on a pod interface")
			continue
		}
		err = r.Guard.Release(n, podIPs(n))
		var refused *enforce.RoutesRefusedError
		switch {
		case errors.As(err, &refused):
			r.Log.Warn("bypass gone; pod interface released from quarantine, but routes in its mark were not restored",
				"interface", n, "routes", refused.Routes)
		case err != nil:
			r.Log.Error("releasing a quarantined interface failed", "interface", n, "err", err)
			continue
		default:
			r.Log.Info("bypass gone; pod interface released from quarantine", "interface", n)
		}
	}
	if r.Metrics != nil {
		if q, err := r.Guard.Quarantined(); err == nil {
			r.Metrics.Quarantined.Set(float64(len(q)))
		}
	}
	return clean
}

// observe records the scan in the metrics; n < 0: the scan failed.
func (r *Reconciler) observe(n int) {
	if r.Metrics == nil {
		return
	}
	r.Metrics.Bypasses.Set(float64(n))
	if q, err := r.Guard.Quarantined(); err == nil {
		r.Metrics.Quarantined.Set(float64(len(q)))
	}
}

func (r *Reconciler) addTaintFor(ctx context.Context, why string) {
	if r.Taint == nil {
		return
	}
	if err := r.Taint.Add(ctx); err != nil {
		r.Log.Error(why+"; tainting the node failed", "err", err)
	}
}

func (r *Reconciler) addTaint(ctx context.Context, cur enforce.Current) {
	if r.Taint == nil {
		return
	}
	what := "missing"
	if cur.Exists {
		what = "not as built"
	}
	if err := r.Taint.Add(ctx); err != nil {
		r.Log.Error("rule set "+what+"; tainting the node failed", "mismatch", cur.Mismatch, "err", err)
		return
	}
	r.Log.Warn("rule set "+what+"; node tainted not-enforcing until it is rebuilt and checked", "mismatch", cur.Mismatch)
}

// removeTaint takes the startup taint off once the rule set is in place and
// the node's connectivity check passes: checked says apply already ran it
// after the change.
func (r *Reconciler) removeTaint(ctx context.Context, checked bool) {
	if r.Taint == nil {
		return
	}
	present, err := r.Taint.Present(ctx)
	if err != nil {
		r.Log.Error("reading the node's taints", "err", err)
		return
	}
	if !present {
		return
	}
	if !checked {
		if err := r.Health.Check(ctx); err != nil {
			r.Log.Warn("node connectivity check failing; keeping the not-enforcing taint", "err", err)
			return
		}
	}
	if err := r.Taint.Remove(ctx); err != nil {
		r.Log.Error("removing the not-enforcing taint", "err", err)
		return
	}
	r.Log.Info("rule set enforcing and node healthy; not-enforcing taint removed")
}

// Registrations returns the current registrations.
func (r *Reconciler) Registrations() []Registration {
	out := make([]Registration, 0, len(r.regs))
	for _, reg := range r.regs {
		out = append(out, reg)
	}
	slices.SortFunc(out, func(a, b Registration) int {
		if a.Interface < b.Interface {
			return -1
		}
		if a.Interface > b.Interface {
			return 1
		}
		return 0
	})
	return out
}

// sameSlot: same pod on the same interface, address and ports.
func sameSlot(a, b Registration) bool {
	return a.Interface == b.Interface && a.PodIP == b.PodIP && a.TunnelPort == b.TunnelPort && a.DNSPort == b.DNSPort
}

// recover seeds the port allocator from the kernel's maps after a restart, so
// existing registrations keep their ports and their rules keep enforcing.
func (r *Reconciler) recover(cur enforce.Current) {
	r.recovered = true
	// The elements of a table whose chains are of an older shape are still
	// the registrations: keep their ports across the rebuild.
	if !cur.Exists || cur.Elements == nil {
		return
	}
	for _, s := range enforce.StateOf(cur.Elements).Sandboxes {
		if s.PodUID == "" {
			continue
		}
		if err := r.Ports.Recover(s.PodUID, Ports{Tunnel: s.TunnelPort, DNS: s.DNSPort}); err != nil {
			r.Log.Warn("not recovering ports", "interface", s.Interface, "err", err)
			continue
		}
		r.Log.Info("recovered registration", "interface", s.Interface, "podUID", s.PodUID,
			"tunnelPort", s.TunnelPort, "dnsPort", s.DNSPort)
	}
}

// candidates classifies every pod on the node and resolves the interfaces
// of those that get an entry. Interfaces claimed twice are left out.
func (r *Reconciler) candidates(ctx context.Context, uplinks []string) ([]candidate, int) {
	exempt := map[string]bool{}
	for _, ns := range r.ExemptNamespaces {
		exempt[ns] = true
	}
	var out []candidate
	pending := 0
	seen := map[string]bool{}
	refused := map[string]bool{}
	for _, pod := range r.Source.Pods() {
		if pod.Spec.HostNetwork || pod.Spec.NodeName != r.NodeName {
			continue
		}
		seen[string(pod.UID)] = true
		var sbx *metav1.ObjectMeta
		if name := sandboxbinding.SandboxName(pod); name != "" {
			sbx = r.Source.Sandbox(pod.Namespace, name)
		}
		b := sandboxbinding.Compute(pod, sbx, r.TrustDomain)
		c := candidate{pod: pod, b: b}
		switch {
		case b.State == sandboxbinding.NotSandbox && exempt[pod.Namespace]:
			if pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed {
				continue
			}
			c.exempt = true
		case b.State.HasIdentity() && sandboxpod.InSystemNamespace(pod):
			// boxe-sandbox-pod does not police kube-system or the
			// install namespace, so no Sandbox runs there: not registered,
			// the standing drop applies.
			if !r.refusedRC[string(pod.UID)] {
				r.Log.Error("Sandbox pod not registered: in a system namespace", "reason", ReasonSystemNamespace,
					"pod", podRef(pod), "systemNamespaces", sandboxpod.SystemNamespaces)
			}
			refused[string(pod.UID)] = true
			continue
		case b.State.HasIdentity() && !sandboxpod.RuntimeClassAllowed(pod, r.SandboxRuntimeClasses):
			// Admission (boxe-sandbox-pod) refuses such a pod; this holds
			// when the policy is missing or bypassed. Not a VM, so no
			// registration: the standing drop applies.
			if !r.refusedRC[string(pod.UID)] {
				r.Log.Error("Sandbox pod not registered: RuntimeClass not allowed", "reason", ReasonRuntimeClassNotAllowed,
					"pod", podRef(pod), "runtimeClass", sandboxpod.RuntimeClass(pod), "allowed", r.SandboxRuntimeClasses)
			}
			refused[string(pod.UID)] = true
			continue
		case b.State.HasIdentity() && sandboxpod.Privileged(pod) && !r.privilegedSafe(ctx, pod):
			// DECISION: a privileged Sandbox pod whose runtime may
			// hand it the node's devices is not a confined Guest:
			// not registered, like a runc pod.
			refused[string(pod.UID)] = true
			continue
		case b.State.HasIdentity() && b.Active && b.PodIP != "":
		default:
			// Unclaimed, Ambiguous, not active, not a Sandbox outside the
			// exempt namespaces: nothing registered, the standing drop applies.
			continue
		}
		iface, err := r.resolve(ctx, pod)
		if err != nil {
			if pod.DeletionTimestamp == nil {
				pending++
				r.Log.Info("interface not resolved yet", "pod", podRef(pod), "state", b.State, "err", err)
			}
			continue
		}
		c.iface = iface
		out = append(out, c)
	}
	for uid := range r.ifaces {
		if !seen[uid] {
			delete(r.ifaces, uid)
		}
	}
	r.refusedRC = refused

	claims := map[string]int{}
	for _, u := range uplinks {
		claims[u] = 2 // a pod resolving to an uplink is always a conflict
	}
	for _, c := range out {
		claims[c.iface.Name]++
	}
	kept := out[:0]
	for _, c := range out {
		if claims[c.iface.Name] > 1 {
			r.Log.Error("interface claimed twice; left to the standing drop", "pod", podRef(c.pod), "interface", c.iface.Name)
			delete(r.ifaces, string(c.pod.UID))
			continue
		}
		kept = append(kept, c)
	}
	return kept, pending
}

// resolve returns the pod's interface, re-resolving when the cached one is
// gone or its name now belongs to another link.
func (r *Reconciler) resolve(ctx context.Context, pod *corev1.Pod) (Interface, error) {
	uid := string(pod.UID)
	if i, ok := r.ifaces[uid]; ok && r.Resolver.Valid(i) {
		return i, nil
	}
	delete(r.ifaces, uid)
	i, err := r.Resolver.Resolve(ctx, pod)
	if err != nil {
		return Interface{}, err
	}
	r.ifaces[uid] = i
	return i, nil
}

// apply commits the change, checks the node's connectivity, and undoes the
// change if it broke a node that was healthy before it. checked reports that
// the check after the change ran and passed.
func (r *Reconciler) apply(ctx context.Context, cur enforce.Current, to enforce.Elements) (checked bool, err error) {
	pre := r.Health.Check(ctx)
	if pre != nil {
		r.Log.Warn("node connectivity already failing before the change; applying without rollback guard", "err", pre)
	}
	if err := r.Table.Apply(cur, to); err != nil {
		return false, fmt.Errorf("applying the rule set (nothing changed): %w", err)
	}
	if pre != nil {
		return false, nil
	}
	post := r.Health.Check(ctx)
	if post == nil {
		return true, nil
	}
	r.Log.Error("node connectivity lost after the change; rolling back", "err", post)
	if err := r.rollback(cur); err != nil {
		r.Log.Error("rollback failed", "err", err)
		return false, fmt.Errorf("%w: %v (rollback also failed: %v)", ErrRolledBack, post, err)
	}
	if r.backoff == 0 {
		r.backoff = 10 * time.Second
	} else if r.backoff < 5*time.Minute {
		r.backoff *= 2
	}
	now := time.Now
	if r.Now != nil {
		now = r.Now
	}
	r.holdUntil = now().Add(r.backoff)
	return false, fmt.Errorf("%w: %v", ErrRolledBack, post)
}

// rollback returns the table to prev, in one transaction. A table that did
// not exist is deleted. A table of another shape cannot be restored as it
// was, and restoring its shape with no elements would drop the uplink, so it
// is deleted too: node connectivity wins over enforcement here, because a
// node cut off from its API server loses every pod on it.
func (r *Reconciler) rollback(prev enforce.Current) error {
	if !prev.Exists || !prev.Current {
		r.Log.Error("rollback deletes the rule set: there is no earlier state to restore")
		return r.Table.Delete()
	}
	now, err := r.Table.Read()
	if err != nil {
		return err
	}
	return r.Table.Apply(now, prev.Elements)
}

func podRef(p *corev1.Pod) string { return p.Namespace + "/" + p.Name }
