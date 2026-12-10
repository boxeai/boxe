package sandboxcli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	certsv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/discovery"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/credentialuri"
	"github.com/boxeai/boxe/internal/installsettings"
	"github.com/boxeai/boxe/internal/policy"
	"github.com/boxeai/boxe/internal/sandboxbinding"
	"github.com/boxeai/boxe/internal/sandboxrender"
)

// What a healthy install holds, named here because the packages that own
// these names are server-only and boxectl may not import them
// (cmd/boxectl/deps_test.go). TestDoctorNamesMatchInstall holds each to its
// owner.
const (
	// labelEnabled is internal/fence's LabelEnabled: an admin sets it to opt
	// a namespace in, and boxe-controller answers with LabelFenced.
	labelEnabled = "boxe.ai/enabled"

	// The ClusterTrustBundles boxe-ca-publish writes (internal/capublish),
	// and the signer whose bundles an admin publishes the public roots under.
	bundleComponentIdentity = "boxe.ai:component-identity:primary"
	bundleEgressMITM        = "boxe.ai:egress-mitm:primary"
	bundleGuestTrust        = "boxe.ai:guest-trust:primary"
	publicRootsSigner       = "boxe.ai/public-roots"
)

// coreComponents are the Deployments every boxe install creates in
// boxe-system. optionalComponents are deployed only when enabled (or already
// present in the namespace).
var coreComponents = []string{
	"boxe-controller",
	"boxe-egress",
	"boxe-credprovider-k8s",
}

var optionalComponents = []string{
	"boxe-identity",
	"boxe-credprovider-aws",
}

// CheckStatus is a check's outcome.
type CheckStatus string

const (
	CheckOK   CheckStatus = "ok"
	CheckWarn CheckStatus = "warn"
	CheckFail CheckStatus = "fail"
	// CheckUnknown: the check could not be made, because the user may not
	// read what it reads or the API server did not answer. It is neither a
	// pass nor a failure.
	CheckUnknown CheckStatus = "unknown"
)

// Check is one thing doctor looked at.
type Check struct {
	Name   string      `json:"name"`
	Status CheckStatus `json:"status"`
	// Finding is what was seen, on one line.
	Finding string `json:"finding"`
	// Fix is what to do about a warn or a fail, on one line; empty
	// otherwise.
	Fix string `json:"fix"`
}

// Diagnosis is doctor's output.
type Diagnosis struct {
	Namespace string `json:"namespace"`
	// OK is false when any check failed. A warn or an unknown leaves it
	// true.
	OK     bool    `json:"ok"`
	Checks []Check `json:"checks"`
}

func passed(name, finding string) Check {
	return Check{Name: name, Status: CheckOK, Finding: finding}
}

func warned(name, finding, fix string) Check {
	return Check{Name: name, Status: CheckWarn, Finding: finding, Fix: fix}
}

func failed(name, finding, fix string) Check {
	return Check{Name: name, Status: CheckFail, Finding: finding, Fix: fix}
}

// unreadable is the result of a check whose read the API server refused or
// did not answer. action names the verb and resource, so a person refused
// by RBAC knows what to ask for.
func unreadable(name, action string, err error) Check {
	return Check{Name: name, Status: CheckUnknown, Finding: fmt.Sprintf("cannot %s: %v", action, shortErr(err))}
}

const doctorSynopsis = "[-n <namespace>] [--context <context>] [--kubeconfig <file>] [-o text|json]"

// RunDoctor runs "boxectl doctor" with args (the arguments after "doctor")
// and returns its exit code: ExitFailed when a check failed.
func RunDoctor(args []string, env Env) int {
	healthy, err := runDoctor(args, env)
	var usage errUsage
	switch {
	case errors.Is(err, flag.ErrHelp):
		return ExitOK
	case errors.As(err, &usage):
		if usage.msg != "" {
			fmt.Fprintf(env.Stderr, "boxectl doctor: %s\n", usage.msg)
		}
		return ExitUsage
	case err != nil:
		fmt.Fprintf(env.Stderr, "boxectl doctor: %v\n", err)
		return ExitFailed
	case !healthy:
		return ExitFailed
	}
	return ExitOK
}

func runDoctor(args []string, env Env) (healthy bool, err error) {
	f := newCommandFlags(env, "doctor", doctorSynopsis).withOutput()
	pos, after, err := f.parse(args)
	if err != nil {
		return false, err
	}
	if len(pos) > 0 || len(after) > 0 {
		return false, errUsage{"doctor takes no arguments"}
	}
	c, ns, err := f.connect(env)
	if err != nil {
		return false, err
	}
	ctx, cancel := env.ctx()
	defer cancel()
	d := diagnose(ctx, c, ns)
	if f.json() {
		return d.OK, writeJSON(env.Stdout, d)
	}
	printDiagnosis(env.Stdout, d)
	return d.OK, nil
}

// diagnose makes every check, the install's first and then the
// namespace's. It only reads.
func diagnose(ctx context.Context, c *Clients, ns string) Diagnosis {
	settings, cfg := checkInstallSettings(ctx, c)
	var runtimeClasses []string
	if cfg != nil {
		runtimeClasses = cfg.RuntimeClasses()
	}
	d := Diagnosis{Namespace: ns, OK: true, Checks: []Check{
		checkAPI(ctx, c),
		settings,
		checkComponents(ctx, c, cfg),
		checkRuntimeClasses(ctx, c, runtimeClasses),
		checkSandboxNodes(ctx, c),
		checkTrustBundles(ctx, c),
		checkNamespace(ctx, c, ns),
		checkSandboxClasses(ctx, c, ns),
		checkEgressPolicies(ctx, c, ns),
	}}
	for _, ch := range d.Checks {
		if ch.Status == CheckFail {
			d.OK = false
		}
	}
	return d
}

// checkAPI asks discovery, which every authenticated user may read, whether
// the API server serves boxe's three kinds.
func checkAPI(ctx context.Context, c *Clients) Check {
	const name = "api"
	const fix = "apply the chart's CRDs: kubectl apply --server-side -f deploy/charts/boxe/crds/ (docs/install.md)"
	gv := v1alpha1.GroupVersion.String()
	l, err := discovery.ToDiscoveryInterfaceWithContext(c.Kube.Discovery()).ServerResourcesForGroupVersionWithContext(ctx, gv)
	switch {
	case apierrors.IsNotFound(err):
		return failed(name, "the API server does not serve "+gv, fix)
	case err != nil:
		return unreadable(name, "discover the resources of "+gv, err)
	}
	var missing []string
	for _, r := range []string{BoxeSandboxGVR.Resource, ClassGVR.Resource, egressGVR.Resource} {
		if !slices.ContainsFunc(l.APIResources, func(a metav1.APIResource) bool { return a.Name == r }) {
			missing = append(missing, r+"."+v1alpha1.GroupVersion.Group)
		}
	}
	if len(missing) > 0 {
		return failed(name, "the API server does not serve "+strings.Join(missing, ", "), fix)
	}
	return passed(name, "sandboxes, sandboxclasses and egresspolicies are served at "+gv)
}

// checkInstallSettings reads boxe-system/boxe-install as the components do,
// returning the parsed settings for downstream checks (nil when absent or
// invalid).
func checkInstallSettings(ctx context.Context, c *Clients) (Check, *installsettings.Settings) {
	const name = "install-settings"
	const fix = "install the chart, which writes it from settings.*: helm upgrade --install boxe ... (docs/install.md)"
	ref := installsettings.Namespace + "/" + installsettings.Name
	cm, err := c.Kube.CoreV1().ConfigMaps(installsettings.Namespace).Get(ctx, installsettings.Name, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		return failed(name, "ConfigMap "+ref+" does not exist", fix), nil
	case err != nil:
		return unreadable(name, "get configmaps "+ref, err), nil
	}
	s, err := installsettings.FromConfigMap(cm)
	if err != nil {
		return failed(name, err.Error(),
			"correct settings.* and upgrade the release (docs/reference/install-settings.md)"), nil
	}
	return passed(name, fmt.Sprintf("trust domain %s, sandboxRuntimeClasses %s", s.TrustDomain, s.SandboxRuntimeClasses)), &s
}

// expectedComponents picks the Deployments expected in boxe-system: always the
// core set, plus aws/identity when aws.boxe.ai is registered in settings, plus
// any optional add-on Deployment already installed (such as standalone
// boxe-identity under addons.identity.enabled=true).
func expectedComponents(cfg *installsettings.Settings, present []appsv1.Deployment) []string {
	want := append([]string(nil), coreComponents...)
	if cfg != nil && cfg.CredentialProviders != "" {
		if regs, err := installsettings.ParseCredentialProviders(cfg.CredentialProviders, cfg.TrustDomain); err == nil {
			for _, r := range regs {
				if r.Name == credentialuri.ProviderAWS {
					want = append(want, "boxe-identity", "boxe-credprovider-aws")
					break
				}
			}
		}
	}
	for _, opt := range optionalComponents {
		if !slices.Contains(want, opt) && slices.ContainsFunc(present, func(d appsv1.Deployment) bool { return d.Name == opt }) {
			want = append(want, opt)
		}
	}
	return want
}

// checkComponents holds each expected boxe Deployment to its own replica count.
// A Deployment scaled to zero serves nothing, so it fails too.
func checkComponents(ctx context.Context, c *Clients, cfg *installsettings.Settings) Check {
	const name = "components"
	l, err := c.Kube.AppsV1().Deployments(installsettings.Namespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return unreadable(name, "list deployments.apps in "+installsettings.Namespace, err)
	}
	want := expectedComponents(cfg, l.Items)
	var missing, short []string
	for _, name := range want {
		i := slices.IndexFunc(l.Items, func(d appsv1.Deployment) bool { return d.Name == name })
		if i < 0 {
			missing = append(missing, name)
			continue
		}
		desired := int32(1)
		if r := l.Items[i].Spec.Replicas; r != nil {
			desired = *r
		}
		if available := l.Items[i].Status.AvailableReplicas; desired == 0 || available < desired {
			short = append(short, fmt.Sprintf("%s has %d of %d replicas available", name, available, desired))
		}
	}
	if len(missing)+len(short) == 0 {
		return passed(name, fmt.Sprintf("%d of %d Deployments available", len(want), len(want)))
	}
	var problems []string
	if len(missing) > 0 {
		problems = append(problems, strings.Join(missing, ", ")+" not installed")
	}
	problems = append(problems, short...)
	finding := fmt.Sprintf("%d of %d Deployments available: %s", len(want)-len(missing)-len(short), len(want), strings.Join(problems, "; "))
	if len(missing) > 0 {
		return failed(name, finding, "install or upgrade the release: helm upgrade --install boxe ... (docs/install.md)")
	}
	return failed(name, finding, fmt.Sprintf("read why its pods are not Ready: kubectl -n %s describe deployment,pods (docs/guides/operations.md)", installsettings.Namespace))
}

// checkRuntimeClasses looks for every RuntimeClass the install settings let
// a Sandbox pod run under: a SandboxClass naming one that does not exist
// makes pods no node can start.
func checkRuntimeClasses(ctx context.Context, c *Clients, names []string) Check {
	const name = "runtime-classes"
	if len(names) == 0 {
		return Check{Name: name, Status: CheckUnknown, Finding: "the install settings are not known, so neither are the RuntimeClasses to look for"}
	}
	var missing []string
	for _, n := range names {
		_, err := c.Kube.NodeV1().RuntimeClasses().Get(ctx, n, metav1.GetOptions{})
		switch {
		case apierrors.IsNotFound(err):
			missing = append(missing, n)
		case err != nil:
			return unreadable(name, "get runtimeclasses.node.k8s.io "+n, err)
		}
	}
	if len(missing) > 0 {
		return failed(name, "RuntimeClass "+strings.Join(missing, ", ")+" named in sandboxRuntimeClasses does not exist",
			"install Kata Containers with that RuntimeClass on the sandbox nodes, or name only existing ones in settings.sandboxRuntimeClasses (docs/install.md)")
	}
	return passed(name, "every RuntimeClass in sandboxRuntimeClasses exists: "+strings.Join(names, ", "))
}

// checkSandboxNodes looks for a node Sandboxes can run on: labelled for
// them, Ready, and tainted so nothing else schedules there. A labelled node
// without the taint still runs Sandboxes, beside other pods, so it warns.
func checkSandboxNodes(ctx context.Context, c *Clients) Check {
	const name = "sandbox-nodes"
	label := sandboxrender.LabelSandboxNode + "=true"
	taint := label + ":" + string(corev1.TaintEffectNoSchedule)
	l, err := c.Kube.CoreV1().Nodes().List(ctx, metav1.ListOptions{LabelSelector: label})
	if err != nil {
		return unreadable(name, "list nodes", err)
	}
	if len(l.Items) == 0 {
		return failed(name, "no node is labelled "+label,
			fmt.Sprintf("dedicate a node: kubectl label node <node> %s && kubectl taint node <node> %s (docs/install.md)", label, taint))
	}
	var untainted, notReady []string
	usable := 0
	for i := range l.Items {
		n := &l.Items[i]
		tainted, ready := sandboxTainted(n), nodeReady(n)
		if !tainted {
			untainted = append(untainted, n.Name)
		}
		if !ready {
			notReady = append(notReady, n.Name)
		}
		if tainted && ready {
			usable++
		}
	}
	finding := fmt.Sprintf("%d of %d sandbox nodes Ready and tainted", usable, len(l.Items))
	fixTaint := fmt.Sprintf("kubectl taint node %s %s", strings.Join(untainted, " "), taint)
	switch {
	case usable == 0 && len(untainted) > 0:
		return failed(name, finding+": "+strings.Join(untainted, ", ")+" lacks the taint", fixTaint)
	case usable == 0:
		return failed(name, finding+": "+strings.Join(notReady, ", ")+" not Ready",
			"read why: kubectl describe node "+strings.Join(notReady, " "))
	case len(untainted) > 0:
		return warned(name, finding+": "+strings.Join(untainted, ", ")+" lacks the taint, so other pods may schedule there", fixTaint)
	}
	return passed(name, finding)
}

func sandboxTainted(n *corev1.Node) bool {
	return slices.ContainsFunc(n.Spec.Taints, func(t corev1.Taint) bool {
		return t.Key == sandboxrender.LabelSandboxNode && t.Effect == corev1.TaintEffectNoSchedule
	})
}

func nodeReady(n *corev1.Node) bool {
	return slices.ContainsFunc(n.Status.Conditions, func(c corev1.NodeCondition) bool {
		return c.Type == corev1.NodeReady && c.Status == corev1.ConditionTrue
	})
}

// checkTrustBundles looks for the four ClusterTrustBundles a Sandbox pod
// and the components mount: the admin's public roots, and the three
// boxe-ca-publish writes. Without public roots there is no Guest trust
// bundle, so that fix comes first.
func checkTrustBundles(ctx context.Context, c *Clients) Check {
	const name = "trust-bundles"
	l, err := c.Kube.CertificatesV1().ClusterTrustBundles().List(ctx, metav1.ListOptions{})
	if err != nil {
		return unreadable(name, "list clustertrustbundles.certificates.k8s.io", err)
	}
	var missing []string
	for _, want := range []string{bundleComponentIdentity, bundleEgressMITM, bundleGuestTrust} {
		if !slices.ContainsFunc(l.Items, func(b certsv1.ClusterTrustBundle) bool { return b.Name == want }) {
			missing = append(missing, want)
		}
	}
	if !slices.ContainsFunc(l.Items, func(b certsv1.ClusterTrustBundle) bool { return b.Spec.SignerName == publicRootsSigner }) {
		return failed(name, "no ClusterTrustBundle of signer "+publicRootsSigner+": no Guest trust bundle is made, and Sandbox pods cannot start",
			"publish the public roots: hack/public-roots.sh (docs/install.md)")
	}
	if len(missing) > 0 {
		return failed(name, "ClusterTrustBundle "+strings.Join(missing, ", ")+" does not exist",
			fmt.Sprintf("run the publisher and read its log: kubectl -n %s create job --from=cronjob/boxe-ca-publish ca-publish-now", installsettings.Namespace))
	}
	return passed(name, "component-identity, egress-mitm, guest-trust and public-roots bundles exist")
}

// checkNamespace reads the two labels that make ns a sandbox namespace. An
// admin sets boxe.ai/enabled; boxe-controller writes the boxe-fence
// NetworkPolicy and only then sets boxe.ai/fenced, without which admission
// refuses every Sandbox pod there. boxe-controller keeps a fenced namespace
// fenced after boxe.ai/enabled is removed, so that state only warns.
func checkNamespace(ctx context.Context, c *Clients, ns string) Check {
	const name = "namespace"
	enable := fmt.Sprintf("a cluster admin opts it in: kubectl label namespace %s %s=true", ns, labelEnabled)
	n, err := c.Kube.CoreV1().Namespaces().Get(ctx, ns, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		return failed(name, "namespace "+ns+" does not exist", "create it, then "+enable)
	case err != nil:
		return unreadable(name, "get namespaces "+ns, err)
	}
	enabled, fenced := n.Labels[labelEnabled] == "true", n.Labels[sandboxbinding.LabelFenced] == "true"
	switch {
	case enabled && fenced:
		return passed(name, ns+" is enabled and fenced")
	case fenced:
		return warned(name, fmt.Sprintf("%s is fenced, but no longer labelled %s=true", ns, labelEnabled), enable)
	case enabled:
		return failed(name, fmt.Sprintf("%s is enabled but not fenced: admission refuses Sandbox pods until boxe-controller sets %s=true", ns, sandboxbinding.LabelFenced),
			fmt.Sprintf("boxe-controller fences it within seconds, and never fences a system namespace: kubectl -n %s logs deployment/boxe-controller", installsettings.Namespace))
	}
	return failed(name, ns+" is not a sandbox namespace: it is not labelled "+labelEnabled+"=true", enable)
}

// checkSandboxClasses asks the API server which SandboxClasses the user
// holds the verb use on in ns, as "boxectl sandbox classes" does. When it
// cannot be asked the answer is unknown, never every class.
func checkSandboxClasses(ctx context.Context, c *Clients, ns string) Check {
	const name = "sandbox-classes"
	resource := ClassGVR.GroupResource().String()
	l, err := c.Dynamic.Resource(ClassGVR).List(ctx, metav1.ListOptions{})
	if err != nil {
		return unreadable(name, "list "+resource, err)
	}
	if len(l.Items) == 0 {
		return failed(name, "no SandboxClass exists",
			"a cluster admin writes one and grants its use (docs/guides/sandboxes.md, examples/sandbox-classes/)")
	}
	var usable []string
	for i := range l.Items {
		class := l.Items[i].GetName()
		ok, err := c.can(ctx, authorizationv1.ResourceAttributes{Namespace: ns, Verb: "use", Group: ClassGVR.Group, Resource: ClassGVR.Resource, Name: class})
		if err != nil {
			return unreadable(name, "create selfsubjectaccessreviews.authorization.k8s.io", err)
		}
		if ok {
			usable = append(usable, class)
		}
	}
	if len(usable) == 0 {
		return failed(name, fmt.Sprintf("you may use none of the %d SandboxClasses in %s", len(l.Items), ns),
			fmt.Sprintf("a cluster admin grants the verb use on %s, by name, in %s (docs/guides/sandboxes.md)", resource, ns))
	}
	slices.Sort(usable)
	return passed(name, fmt.Sprintf("you may use %d of %d SandboxClasses in %s: %s", len(usable), len(l.Items), ns, strings.Join(usable, ", ")))
}

// checkEgressPolicies counts the namespace's EgressPolicies and those not
// Accepted, read as the summaries read them (egressStatus). Policies are
// the namespace's own content, not the install's, so their absence or
// rejection warns: a Sandbox still starts, with no egress.
func checkEgressPolicies(ctx context.Context, c *Clients, ns string) Check {
	const name = "egress-policies"
	policies, bad, err := c.listEgress(ctx, ns)
	if err != nil {
		return unreadable(name, "list "+egressGVR.GroupResource().String()+" in "+ns, err)
	}
	if len(policies) == 0 {
		return warned(name, "no EgressPolicy in "+ns+": its Sandboxes have no egress at all, not even DNS",
			"apply an EgressPolicy that selects them (docs/guides/egress.md)")
	}
	var notAccepted []string
	for _, p := range policies {
		if egressStatus(p, bad[policy.PolicyRef{Namespace: p.Namespace, Name: p.Name}]).Accepted != string(metav1.ConditionTrue) {
			notAccepted = append(notAccepted, p.Name)
		}
	}
	if len(notAccepted) > 0 {
		return warned(name, fmt.Sprintf("%d of %d EgressPolicies in %s Accepted; not Accepted, so allowing nothing: %s", len(policies)-len(notAccepted), len(policies), ns, strings.Join(notAccepted, ", ")),
			fmt.Sprintf("read each one's Accepted condition (kubectl -n %s describe egresspolicy <name>) and check it with boxectl lint", ns))
	}
	return passed(name, fmt.Sprintf("%d of %d EgressPolicies in %s Accepted", len(policies), len(policies), ns))
}

// printDiagnosis writes one line per check, status first, and under a warn
// or a fail its fix.
func printDiagnosis(w io.Writer, d Diagnosis) {
	width := 0
	for _, c := range d.Checks {
		width = max(width, len(c.Name))
	}
	counts := map[CheckStatus]int{}
	for _, c := range d.Checks {
		counts[c.Status]++
		fmt.Fprintf(w, "%-*s  %-*s  %s\n", len(CheckUnknown), c.Status, width, c.Name, c.Finding)
		if c.Fix != "" {
			fmt.Fprintf(w, "%*sfix: %s\n", len(CheckUnknown)+2+width+2, "", c.Fix)
		}
	}
	fmt.Fprintf(w, "\n%d checks: %d ok, %d warn, %d fail, %d unknown\n", len(d.Checks),
		counts[CheckOK], counts[CheckWarn], counts[CheckFail], counts[CheckUnknown])
}
