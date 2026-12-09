// Package sandboxrender turns a SandboxClass, a Sandbox and the install's
// settings into the pod a Sandbox runs
// (docs/dev/architecture.md section 8), or into a typed refusal. It is
// pure: no API calls, no clock. boxe-controller's reconciler
// (internal/sandboxreconcile) is its only caller in the product; boxectl
// and the tests use it to say in advance what a class allows.
//
// What the class and the Sandbox choose is bounded here; what protects the
// node is fixed here and enforced again, independently, by the
// boxe-sandbox-pod admission policy, which does not trust this
// renderer to be right:
//
//   - the class's RuntimeClass, which must be one of the install's;
//   - automountServiceAccountToken false, no pod-certificate volume, and
//     only the boxe-forwarder projected token (audience boxe-egress, 1 h);
//   - no host namespaces and no hostPath;
//   - exec-only probes;
//   - no pod annotations at all, so no io.katacontainers.* setting can be
//     asked for;
//   - boxe's node selector (boxe.dev/sandbox-node: "true") and its
//     toleration, which placement only narrows or adds to.
//
// Also fixed, for simplicity: no service links, one container named main,
// the boxe-forwarder native sidecar (initContainer with restartPolicy Always)
// that redirects VM TCP and DNS to boxe-egress, the trust volume with the two
// ClusterTrustBundles and the CA variables, networkPolicyManagement Unmanaged,
// requests equal to limits on main.
//
// The security level decides what agent code may do to its own
// Guest, never to the node: NonRoot (the class's UID and GID, 1000 when
// absent; no capabilities), Root (UID 0,
// the runtime's default capabilities plus the class's additions) or
// Privileged (privileged: true inside the VM, which requires Kata
// privileged_without_host_devices = true on sandbox nodes).
package sandboxrender

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/installsettings"
	"github.com/boxeai/boxe/internal/sandboxbinding"
)

// Labels and keys boxe sets.
const (
	// LabelClass is set on every class-made pod: its value is the class's
	// name, so a policy can select a class with no label an admin wrote.
	LabelClass = "boxe.dev/class"
	// LabelSandbox is the per-Sandbox selection label. The binding derives
	// it from the identity name (sandboxbinding.SelectionLabels); no class,
	// template or pod sets it, and the renderer never writes it.
	LabelSandbox = sandboxbinding.LabelSandbox
	// LabelFenced is the network-fence marker admission stamps on every
	// Sandbox pod; a class may not set it.
	LabelFenced = sandboxbinding.LabelFenced
	// LabelSandboxNode is the node label Sandboxes run on.
	LabelSandboxNode = "boxe.dev/sandbox-node"
	labelPrefix      = "boxe.dev/"
)

// The pod's fixed names.
const (
	ContainerMain      = "main"
	ContainerForwarder = "boxe-forwarder"
	VolumeTrust        = "trust"
	VolumeForwarder    = "boxe-forwarder"
	VolumeDisk         = "disk"
	TrustDir           = "/etc/boxe/trust"
	TrustBundle        = TrustDir + "/ca-bundle.pem"
	// MITMBundle is the interception roots alone, which the base image
	// installs into the system store.
	MITMBundle = TrustDir + "/boxe-mitm.pem"
	// ForwarderDir is where boxe-forwarder mounts its audience-scoped token
	// and the component CA trust bundle.
	ForwarderDir = "/var/run/boxe-forwarder"
	// ForwarderAudience is the projected ServiceAccountToken audience accepted
	// by boxe-egress.
	ForwarderAudience = "boxe-egress"
	// ForwarderTokenExpirationSeconds is the projected token lifetime (1 h).
	ForwarderTokenExpirationSeconds int64 = 3600
	// NonRootUID is the UID and GID of level NonRoot when the class sets
	// neither security.runAsUser nor security.runAsGroup.
	NonRootUID int64 = 1000
	// MaxID is the largest UID or GID a class may set.
	MaxID int64 = 2147483647
)

// The ClusterTrustBundle signers a Sandbox pod mounts: the Guest bundle
// (the public roots and the interception roots, joined by boxe-ca-publish),
// the interception roots alone, and the component identity roots for
// boxe-forwarder to verify boxe-egress.
const (
	SignerGuestTrust        = "boxe.dev/guest-trust"
	SignerEgressMITM        = "boxe.dev/egress-mitm"
	SignerComponentIdentity = "boxe.dev/component-identity"
	SignerPublicRoots       = "boxe.dev/public-roots"
)

// TrustEnv are the variables boxe sets in container main, every one
// pointing at the joined trust bundle. Neither a class nor a Sandbox may
// set one of these names.
var TrustEnv = []string{"SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO", "PIP_CERT",
	"AWS_CA_BUNDLE", "CARGO_HTTP_CAINFO", "DENO_CERT", "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH", "CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE"}

// Settings are the install settings the renderer needs.
type Settings struct {
	// RuntimeClasses is the install's sandboxRuntimeClasses.
	RuntimeClasses []string
	// TrustDomain is the install's SPIFFE trust domain (default boxe.local).
	TrustDomain string
	// ForwarderImage is the boxe-forwarder sidecar image.
	ForwarderImage string
	// ForwarderPullPolicy is the pull policy for boxe-forwarder.
	ForwarderPullPolicy corev1.PullPolicy
	// EgressAddr is boxe-egress's ClusterIP:8443 address passed as BOXE_EGRESS_ADDR.
	EgressAddr string
}

// SettingsFrom takes the renderer's settings from the install's.
func SettingsFrom(s installsettings.Settings) Settings {
	return Settings{RuntimeClasses: s.RuntimeClasses(), TrustDomain: s.TrustDomain}
}

// Refusal is why a Sandbox gets no backend objects: a Claimed reason
// and a message for people.
type Refusal struct {
	Reason  string
	Message string
}

func (r *Refusal) Error() string { return r.Reason + ": " + r.Message }

func refuse(reason, format string, a ...any) *Refusal {
	return &Refusal{Reason: reason, Message: fmt.Sprintf(format, a...)}
}

// Resolved are a Sandbox's effective choices inside its class.
type Resolved struct {
	Image  string
	CPU    resource.Quantity
	Memory resource.Quantity
	Level  v1alpha1.SecurityLevel
	// UID and GID are level NonRoot's; unused at the other levels.
	UID, GID int64
}

// IDs are the UID and GID of the class's level NonRoot: its runAsUser and
// runAsGroup, NonRootUID for each one absent.
func IDs(c *v1alpha1.SandboxClass) (uid, gid int64) {
	uid, gid = NonRootUID, NonRootUID
	if sec := c.Spec.Security; sec != nil {
		if sec.RunAsUser != nil {
			uid = *sec.RunAsUser
		}
		if sec.RunAsGroup != nil {
			gid = *sec.RunAsGroup
		}
	}
	return uid, gid
}

// Level is the class's security level: NonRoot when absent.
func Level(c *v1alpha1.SandboxClass) v1alpha1.SecurityLevel {
	if c.Spec.Security == nil || c.Spec.Security.Level == "" {
		return v1alpha1.SecurityNonRoot
	}
	return c.Spec.Security.Level
}

var (
	dnsLabel     = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
	imagePattern = regexp.MustCompile(`^[A-Za-z0-9][-A-Za-z0-9.]*(:[0-9]+)?(/[a-z0-9]+([._-]+[a-z0-9]+)*)*/?$`)
	envName      = regexp.MustCompile(`^[!-<>-~]+$`)
	mountPath    = regexp.MustCompile(`^(/[A-Za-z0-9._-]+)+$`)
)

// ValidateClass checks the whole class as the CRD's schema does, and
// beyond it: the RuntimeClass is one of the install's. It is run again on
// every render, so a class an older CRD pruned or admitted is held to this
// build's rules. It returns every problem found.
func ValidateClass(c *v1alpha1.SandboxClass, s Settings) error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	sp := &c.Spec
	if len(c.Name) > 63 || !dnsLabel.MatchString(c.Name) {
		add("name %q is not a DNS label of at most 63 characters", c.Name)
	}
	switch {
	case sp.RuntimeClassName == "":
		add("runtimeClassName is required")
	case !slices.Contains(s.RuntimeClasses, sp.RuntimeClassName):
		add("runtimeClassName %s is not one of the install's sandboxRuntimeClasses [%s] (ConfigMap boxe-system/boxe-install)",
			sp.RuntimeClassName, strings.Join(s.RuntimeClasses, ","))
	}
	if err := installsettings.ValidateImage(sp.Image.Default); err != nil {
		add("image.default: %v", err)
	}
	if len(sp.Image.Allowed) > 32 {
		add("image.allowed has %d entries, at most 32", len(sp.Image.Allowed))
	}
	for i, e := range sp.Image.Allowed {
		switch {
		case e == "*" && len(sp.Image.Allowed) != 1:
			add("image.allowed: '*' must be the only entry")
		case e == "*":
		case len(e) > 512 || !imagePattern.MatchString(string(e)):
			add("image.allowed[%d] %q is neither a repository without tag or digest nor a prefix ending in /", i, e)
		case slices.Contains(sp.Image.Allowed[:i], e):
			add("image.allowed lists %q twice", e)
		}
	}
	def, err := resources(sp.Resources.Default.CPU, sp.Resources.Default.Memory)
	if err != nil {
		add("resources.default: %v", err)
	}
	if m := sp.Resources.Max; m != nil && err == nil {
		for _, q := range []struct {
			name string
			v    *v1alpha1.Quantity
			def  resource.Quantity
		}{{"cpu", m.CPU, def[0]}, {"memory", m.Memory, def[1]}} {
			if q.v == nil {
				continue
			}
			v, err := q.v.Parse()
			switch {
			case err != nil:
				add("resources.max.%s: %v", q.name, err)
			case v.Cmp(q.def) < 0:
				add("resources.max.%s %s is below the default %s", q.name, v.String(), q.def.String())
			}
		}
	}
	if len(sp.Labels) > 8 {
		add("labels has %d entries, at most 8", len(sp.Labels))
	}
	for k, v := range sp.Labels {
		switch {
		case !strings.HasPrefix(k, labelPrefix):
			add("label %s: a class label key must start with %s", k, labelPrefix)
		case k == LabelSandbox || k == LabelClass || k == LabelFenced:
			add("label %s: boxe sets it; a class may not", k)
		case len(validation.IsQualifiedName(k)) > 0:
			add("label %s: %s", k, strings.Join(validation.IsQualifiedName(k), "; "))
		}
		if errs := validation.IsValidLabelValue(string(v)); len(errs) > 0 {
			add("label %s value %q: %s", k, v, strings.Join(errs, "; "))
		}
	}
	if err := validateEnv("env", sp.Env); err != nil {
		errs = append(errs, err)
	}
	for _, e := range sp.Env {
		if slices.Contains(TrustEnv, e.Name) {
			add("env %s: boxe sets it (the trust bundle)", e.Name)
		}
	}
	if d := sp.Disk; d != nil {
		if err := validateMountPath(d.MountPath); err != nil {
			add("disk.mountPath: %v", err)
		}
		if q, err := d.Size.Parse(); err != nil || q.Sign() <= 0 {
			add("disk.size %q must be a quantity above zero", d.Size)
		}
	}
	if sec := sp.Security; sec != nil {
		switch sec.Level {
		case "", v1alpha1.SecurityNonRoot, v1alpha1.SecurityRoot, v1alpha1.SecurityPrivileged:
		default:
			add("security.level %q is not NonRoot, Root or Privileged", sec.Level)
		}
		if len(sec.AddCapabilities) > 0 && sec.Level != v1alpha1.SecurityRoot {
			add("security.addCapabilities is allowed only at level Root")
		}
		for _, id := range []struct {
			name string
			v    *int64
		}{{"runAsUser", sec.RunAsUser}, {"runAsGroup", sec.RunAsGroup}} {
			if id.v == nil {
				continue
			}
			if *id.v < 1 || *id.v > MaxID {
				add("security.%s %d must be 1 to %d (0 is root)", id.name, *id.v, MaxID)
			}
			if sec.Level != "" && sec.Level != v1alpha1.SecurityNonRoot {
				add("security.%s is allowed only at level NonRoot", id.name)
			}
		}
		for i, cp := range sec.AddCapabilities {
			if !slices.Contains(v1alpha1.Capabilities, cp) {
				add("security.addCapabilities[%d] %q is not a Linux capability name (without CAP_; ALL is not one)", i, cp)
			}
			if slices.Contains(sec.AddCapabilities[:i], cp) {
				add("security.addCapabilities lists %s twice", cp)
			}
		}
	}
	if len(sp.ReadyCommand) > 16 {
		add("readyCommand has %d items, at most 16", len(sp.ReadyCommand))
	}
	for i, a := range sp.ReadyCommand {
		if len(a) > 1024 {
			add("readyCommand[%d] is longer than 1024 bytes", i)
		}
	}
	if pl := sp.Placement; pl != nil {
		if len(pl.NodeSelector) > 8 {
			add("placement.nodeSelector has %d entries, at most 8", len(pl.NodeSelector))
		}
		for k, v := range pl.NodeSelector {
			if k == LabelSandboxNode {
				add("placement.nodeSelector may not set %s (boxe sets it)", k)
			}
			if es := validation.IsQualifiedName(k); len(es) > 0 {
				add("placement.nodeSelector key %s: %s", k, strings.Join(es, "; "))
			}
			if es := validation.IsValidLabelValue(string(v)); len(es) > 0 {
				add("placement.nodeSelector %s value %q: %s", k, v, strings.Join(es, "; "))
			}
		}
		if len(pl.Tolerations) > 8 {
			add("placement.tolerations has %d entries, at most 8", len(pl.Tolerations))
		}
		for i, t := range pl.Tolerations {
			// DECISION: no wildcard toleration.
			if t.Key == "" {
				add("placement.tolerations[%d] names no key (a wildcard)", i)
			}
			switch t.Operator {
			case "", corev1.TolerationOpEqual, corev1.TolerationOpExists:
			default:
				add("placement.tolerations[%d] operator %q", i, t.Operator)
			}
			switch t.Effect {
			case "", corev1.TaintEffectNoSchedule, corev1.TaintEffectPreferNoSchedule, corev1.TaintEffectNoExecute:
			default:
				add("placement.tolerations[%d] effect %q", i, t.Effect)
			}
		}
	}
	return errors.Join(errs...)
}

func validateMountPath(p string) error {
	if len(p) < 2 || len(p) > 256 || !mountPath.MatchString(p) {
		return fmt.Errorf("%q is not an absolute path of 2-256 bytes of letters, digits, '.', '_' and '-'", p)
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "." || seg == ".." {
			return fmt.Errorf("%q holds a . or .. segment", p)
		}
	}
	for _, under := range []string{"/etc/boxe", "/proc", "/sys", "/dev"} {
		if p == under || strings.HasPrefix(p, under+"/") {
			return fmt.Errorf("%q is under %s", p, under)
		}
	}
	return nil
}

func validateEnv(field string, env []v1alpha1.EnvVar) error {
	var errs []error
	if len(env) > 32 {
		errs = append(errs, fmt.Errorf("%s has %d entries, at most 32", field, len(env)))
	}
	for i, e := range env {
		if len(e.Name) > 256 || !envName.MatchString(e.Name) {
			errs = append(errs, fmt.Errorf("%s[%d] name %q is not 1-256 printable ASCII characters without space or '='", field, i, e.Name))
		}
		if len(e.Value) > 8192 {
			errs = append(errs, fmt.Errorf("%s %s: value longer than 8192 bytes", field, e.Name))
		}
		for _, o := range env[:i] {
			if o.Name == e.Name {
				errs = append(errs, fmt.Errorf("%s lists %s twice", field, e.Name))
			}
		}
	}
	return errors.Join(errs...)
}

func resources(cpu, mem v1alpha1.Quantity) ([2]resource.Quantity, error) {
	c, err := cpu.Parse()
	if err != nil {
		return [2]resource.Quantity{}, fmt.Errorf("cpu: %w", err)
	}
	m, err := mem.Parse()
	if err != nil {
		return [2]resource.Quantity{}, fmt.Errorf("memory: %w", err)
	}
	if c.Sign() <= 0 || m.Sign() <= 0 {
		return [2]resource.Quantity{}, errors.New("cpu and memory must both be above zero")
	}
	return [2]resource.Quantity{c, m}, nil
}

// Repository is image without its tag or digest: everything before an
// '@', and before a ':' in the last path segment.
func Repository(image string) string {
	if i := strings.IndexByte(image, '@'); i >= 0 {
		image = image[:i]
	}
	last := strings.LastIndexByte(image, '/')
	if i := strings.LastIndexByte(image, ':'); i > last {
		image = image[:i]
	}
	return image
}

// ImageAllowed reports whether a Sandbox of class img may run image: the
// default exactly, anything under ["*"], or an image whose repository is
// an exact entry or starts with an entry ending in "/". Literal string
// comparison, no normalisation.
func ImageAllowed(img v1alpha1.ClassImage, image string) bool {
	if image == img.Default {
		return true
	}
	repo := Repository(image)
	if repo == "" || strings.HasSuffix(repo, "/") {
		return false
	}
	for _, e := range img.Allowed {
		switch s := string(e); {
		case s == "*":
			return len(img.Allowed) == 1
		case strings.HasSuffix(s, "/") && strings.HasPrefix(repo, s) && len(repo) > len(s):
			return true
		case s == repo:
			return true
		}
	}
	return false
}

// Resolve checks a Sandbox's choices against its class and returns what it
// gets, or the refusal. The class must already be valid (ValidateClass).
func Resolve(c *v1alpha1.SandboxClass, sb *v1alpha1.Sandbox) (Resolved, *Refusal) {
	r := Resolved{Image: c.Spec.Image.Default, Level: Level(c)}
	r.UID, r.GID = IDs(c)
	if img := sb.Spec.Image; img != "" {
		if err := installsettings.ValidateImage(img); err != nil {
			return r, refuse(v1alpha1.ReasonImageNotAllowed, "image: %v", err)
		}
		if !ImageAllowed(c.Spec.Image, img) {
			allowed := "only its default image " + c.Spec.Image.Default
			if len(c.Spec.Image.Allowed) > 0 {
				var es []string
				for _, e := range c.Spec.Image.Allowed {
					es = append(es, string(e))
				}
				allowed = "its default image " + c.Spec.Image.Default + " and " + strings.Join(es, ", ")
			}
			return r, refuse(v1alpha1.ReasonImageNotAllowed, "image %s is not allowed by SandboxClass %s, which allows %s", img, c.Name, allowed)
		}
		r.Image = img
	}
	def, err := resources(c.Spec.Resources.Default.CPU, c.Spec.Resources.Default.Memory)
	if err != nil {
		return r, refuse(v1alpha1.ReasonClassNotAccepted, "resources.default: %v", err)
	}
	r.CPU, r.Memory = def[0], def[1]
	if want := sb.Spec.Resources; want != nil {
		for _, q := range []struct {
			name string
			want *v1alpha1.Quantity
			max  *v1alpha1.Quantity
			def  resource.Quantity
			into *resource.Quantity
		}{
			{"cpu", want.CPU, maxOf(c, true), def[0], &r.CPU},
			{"memory", want.Memory, maxOf(c, false), def[1], &r.Memory},
		} {
			if q.want == nil {
				continue
			}
			v, err := q.want.Parse()
			if err != nil || v.Sign() <= 0 {
				return r, refuse(v1alpha1.ReasonResourcesNotAllowed, "resources.%s %q must be a quantity above zero", q.name, *q.want)
			}
			limit, how := q.def, "its default, as it sets no max"
			if q.max != nil {
				m, err := q.max.Parse()
				if err != nil {
					return r, refuse(v1alpha1.ReasonClassNotAccepted, "resources.max.%s: %v", q.name, err)
				}
				limit, how = m, "its max"
			}
			if v.Cmp(limit) > 0 {
				return r, refuse(v1alpha1.ReasonResourcesNotAllowed, "resources.%s %s is above SandboxClass %s's %s %s, %s", q.name, v.String(), c.Name, q.name, limit.String(), how)
			}
			*q.into = v
		}
	}
	if err := validateEnv("env", sb.Spec.Env); err != nil {
		return r, refuse(v1alpha1.ReasonEnvNotAllowed, "%v", err)
	}
	for _, e := range sb.Spec.Env {
		switch {
		case slices.Contains(TrustEnv, e.Name):
			return r, refuse(v1alpha1.ReasonEnvNotAllowed, "env %s is set by boxe (the trust bundle); a Sandbox's env only adds names", e.Name)
		case slices.ContainsFunc(c.Spec.Env, func(ce v1alpha1.EnvVar) bool { return ce.Name == e.Name }):
			// DECISION: env is add-only.
			return r, refuse(v1alpha1.ReasonEnvNotAllowed, "env %s is set by SandboxClass %s; a Sandbox's env only adds names", e.Name, c.Name)
		}
	}
	if len(sb.Spec.Command) > 64 || len(sb.Spec.Args) > 64 {
		return r, refuse(v1alpha1.ReasonClassNotAccepted, "command and args are at most 64 items each")
	}
	return r, nil
}

func maxOf(c *v1alpha1.SandboxClass, cpu bool) *v1alpha1.Quantity {
	m := c.Spec.Resources.Max
	switch {
	case m == nil:
		return nil
	case cpu:
		return m.CPU
	default:
		return m.Memory
	}
}

// literal escapes s so the kubelet's $(VAR) expansion gives back s.
func literal(s string) string { return strings.ReplaceAll(s, "$", "$$") }

// Render returns the pod template for Sandbox sb of class c, or why there
// is none: ClassNotAccepted, ImageNotAllowed, ResourcesNotAllowed or
// EnvNotAllowed.
func Render(c *v1alpha1.SandboxClass, sb *v1alpha1.Sandbox, s Settings) (corev1.PodTemplateSpec, *Refusal) {
	if err := ValidateClass(c, s); err != nil {
		return corev1.PodTemplateSpec{}, refuse(v1alpha1.ReasonClassNotAccepted, "SandboxClass %s is not accepted: %v", c.Name, oneLine(err))
	}
	r, ref := Resolve(c, sb)
	if ref != nil {
		return corev1.PodTemplateSpec{}, ref
	}
	sp := &c.Spec
	labels := map[string]string{LabelClass: c.Name}
	for k, v := range sp.Labels {
		labels[k] = string(v)
	}
	nodeSel := map[string]string{LabelSandboxNode: "true"}
	tol := []corev1.Toleration{{Key: LabelSandboxNode, Operator: corev1.TolerationOpExists, Effect: corev1.TaintEffectNoSchedule}}
	if pl := sp.Placement; pl != nil {
		for k, v := range pl.NodeSelector {
			nodeSel[k] = string(v)
		}
		tol = append(tol, pl.Tolerations...)
	}

	var env []corev1.EnvVar
	for _, n := range TrustEnv {
		env = append(env, corev1.EnvVar{Name: n, Value: TrustBundle})
	}
	for _, e := range append(append([]v1alpha1.EnvVar(nil), sp.Env...), sb.Spec.Env...) {
		env = append(env, corev1.EnvVar{Name: e.Name, Value: literal(e.Value)})
	}
	res := corev1.ResourceList{corev1.ResourceCPU: r.CPU, corev1.ResourceMemory: r.Memory}
	main := corev1.Container{
		Name:            ContainerMain,
		Image:           r.Image,
		Env:             env,
		Resources:       corev1.ResourceRequirements{Requests: res, Limits: res.DeepCopy()},
		SecurityContext: mainSecurity(r, sp.Security),
		VolumeMounts:    []corev1.VolumeMount{{Name: VolumeTrust, MountPath: TrustDir, ReadOnly: true}},
	}
	for _, a := range sb.Spec.Command {
		main.Command = append(main.Command, literal(string(a)))
	}
	for _, a := range sb.Spec.Args {
		main.Args = append(main.Args, literal(string(a)))
	}
	if len(sp.ReadyCommand) > 0 {
		var cmd []string
		for _, a := range sp.ReadyCommand {
			cmd = append(cmd, string(a))
		}
		main.ReadinessProbe = &corev1.Probe{ProbeHandler: corev1.ProbeHandler{Exec: &corev1.ExecAction{Command: cmd}},
			PeriodSeconds: 5, FailureThreshold: 60}
	}
	volumes := []corev1.Volume{
		// The Guest bundle and the interception roots alone, straight from
		// their ClusterTrustBundles.
		{Name: VolumeTrust, VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{Sources: []corev1.VolumeProjection{
			{ClusterTrustBundle: &corev1.ClusterTrustBundleProjection{SignerName: ptr(SignerGuestTrust), LabelSelector: &metav1.LabelSelector{}, Path: "ca-bundle.pem"}},
			{ClusterTrustBundle: &corev1.ClusterTrustBundleProjection{SignerName: ptr(SignerEgressMITM), LabelSelector: &metav1.LabelSelector{}, Path: "boxe-mitm.pem"}},
		}}}},
		// The forwarder's audience-scoped pod token and component CA bundle.
		{Name: VolumeForwarder, VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{Sources: []corev1.VolumeProjection{
			{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{
				Audience:          ForwarderAudience,
				ExpirationSeconds: ptr(ForwarderTokenExpirationSeconds),
				Path:              "token",
			}},
			{ClusterTrustBundle: &corev1.ClusterTrustBundleProjection{
				SignerName:    ptr(SignerComponentIdentity),
				LabelSelector: &metav1.LabelSelector{},
				Path:          "ca.pem",
			}},
		}}}},
	}
	if d := sp.Disk; d != nil {
		size, _ := d.Size.Parse()
		volumes = append(volumes, corev1.Volume{Name: VolumeDisk, VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{SizeLimit: &size}}})
		main.VolumeMounts = append(main.VolumeMounts, corev1.VolumeMount{Name: VolumeDisk, MountPath: d.MountPath})
	}
	td := s.TrustDomain
	if td == "" {
		td = "boxe.local"
	}
	fwdImage := s.ForwarderImage
	if fwdImage == "" {
		return corev1.PodTemplateSpec{}, refuse(v1alpha1.ReasonBackendRefused, "boxe-controller has no forwarder image configured")
	}
	if s.EgressAddr == "" {
		return corev1.PodTemplateSpec{}, refuse(v1alpha1.ReasonBackendRefused, "boxe-controller has no boxe-egress address configured")
	}
	forwarder := corev1.Container{
		Name:            ContainerForwarder,
		Image:           fwdImage,
		ImagePullPolicy: s.ForwarderPullPolicy,
		RestartPolicy:   ptr(corev1.ContainerRestartPolicyAlways),
		Args:            []string{"forwarder"},
		Env: []corev1.EnvVar{
			{Name: "BOXE_EGRESS_ADDR", Value: s.EgressAddr},
			{Name: "BOXE_TRUST_DOMAIN", Value: td},
		},
		Resources: corev1.ResourceRequirements{
			Requests: corev1.ResourceList{
				corev1.ResourceCPU:    resource.MustParse("10m"),
				corev1.ResourceMemory: resource.MustParse("32Mi"),
			},
			Limits: corev1.ResourceList{
				corev1.ResourceMemory: resource.MustParse("64Mi"),
			},
		},
		SecurityContext: &corev1.SecurityContext{
			RunAsNonRoot:             ptr(false),
			RunAsUser:                ptr(int64(0)),
			RunAsGroup:               ptr(int64(0)),
			Privileged:               ptr(false),
			AllowPrivilegeEscalation: ptr(false),
			ReadOnlyRootFilesystem:   ptr(true),
			Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}, Add: []corev1.Capability{"NET_ADMIN"}},
			SeccompProfile:           &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault},
		},
		StartupProbe: &corev1.Probe{
			ProbeHandler:     corev1.ProbeHandler{Exec: &corev1.ExecAction{Command: []string{"/app", "forwarder", "ready"}}},
			PeriodSeconds:    1,
			FailureThreshold: 30,
		},
		ReadinessProbe: &corev1.Probe{
			ProbeHandler:     corev1.ProbeHandler{Exec: &corev1.ExecAction{Command: []string{"/app", "forwarder", "ready"}}},
			PeriodSeconds:    5,
			FailureThreshold: 3,
		},
		VolumeMounts: []corev1.VolumeMount{
			{Name: VolumeForwarder, MountPath: ForwarderDir, ReadOnly: true},
		},
	}
	pod := corev1.PodTemplateSpec{
		ObjectMeta: metav1.ObjectMeta{Labels: labels},
		Spec: corev1.PodSpec{
			RuntimeClassName:             ptr(sp.RuntimeClassName),
			AutomountServiceAccountToken: ptr(false),
			EnableServiceLinks:           ptr(false),
			NodeSelector:                 nodeSel,
			Tolerations:                  tol,
			InitContainers:               []corev1.Container{forwarder},
			Containers:                   []corev1.Container{main},
			Volumes:                      volumes,
		},
	}
	if r.Level == v1alpha1.SecurityNonRoot {
		pod.Spec.SecurityContext = &corev1.PodSecurityContext{RunAsNonRoot: ptr(true), RunAsUser: ptr(r.UID), RunAsGroup: ptr(r.GID),
			FSGroup: ptr(r.GID), SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}}
	}
	return pod, nil
}

func nonRoot(uid, gid int64) *corev1.SecurityContext {
	return &corev1.SecurityContext{RunAsNonRoot: ptr(true), RunAsUser: ptr(uid), RunAsGroup: ptr(gid),
		AllowPrivilegeEscalation: ptr(false), Privileged: ptr(false), Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
		SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}}
}

// mainSecurity is container main's security context at r's level.
func mainSecurity(r Resolved, sec *v1alpha1.ClassSecurity) *corev1.SecurityContext {
	switch r.Level {
	case v1alpha1.SecurityRoot:
		sc := &corev1.SecurityContext{RunAsNonRoot: ptr(false), RunAsUser: ptr(int64(0)), RunAsGroup: ptr(int64(0)), Privileged: ptr(false),
			SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}}
		if sec != nil && len(sec.AddCapabilities) > 0 {
			// DECISION: capabilities only add.
			sc.Capabilities = &corev1.Capabilities{}
			for _, c := range sec.AddCapabilities {
				sc.Capabilities.Add = append(sc.Capabilities.Add, corev1.Capability(c))
			}
		}
		return sc
	case v1alpha1.SecurityPrivileged:
		return &corev1.SecurityContext{RunAsNonRoot: ptr(false), RunAsUser: ptr(int64(0)), RunAsGroup: ptr(int64(0)), Privileged: ptr(true),
			SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeUnconfined}}
	}
	// The class's IDs, still with every capability dropped (SETUID
	// and SETGID included) and no privilege escalation.
	return nonRoot(r.UID, r.GID)
}

func oneLine(err error) string { return strings.ReplaceAll(err.Error(), "\n", "; ") }

func ptr[T any](v T) *T { return &v }

// BackendName is the name of the SandboxTemplate and SandboxWarmPool
// boxe-controller renders for the Sandbox with this UID: unique per
// Sandbox, so a re-created Sandbox of the same name never meets another's.
func BackendName(uid types.UID) string { return "boxe-" + string(uid) }

// The agent-sandbox kinds the backend objects are.
var (
	TemplateGVK = schema.GroupVersionKind{Group: "extensions.agents.x-k8s.io", Version: "v1beta1", Kind: "SandboxTemplate"}
	WarmPoolGVK = schema.GroupVersionKind{Group: "extensions.agents.x-k8s.io", Version: "v1beta1", Kind: "SandboxWarmPool"}
)

// OwnerRef is the controller ownerReference every backend object carries:
// the boxe Sandbox, by UID.
func OwnerRef(sb *v1alpha1.Sandbox) metav1.OwnerReference {
	return metav1.OwnerReference{APIVersion: v1alpha1.GroupVersion.String(), Kind: "Sandbox", Name: sb.Name, UID: sb.UID,
		Controller: ptr(true), BlockOwnerDeletion: ptr(true)}
}

// Template is the SandboxTemplate holding pod, owned by sb. It carries no
// labels, annotations or creator stamp of its own: the stamp travels on the
// claim, and the pod's labels are pod's.
func Template(sb *v1alpha1.Sandbox, pod corev1.PodTemplateSpec) (*unstructured.Unstructured, error) {
	return template(BackendName(sb.UID), sb.Namespace, OwnerRef(sb), pod)
}

func template(name, ns string, owner metav1.OwnerReference, pod corev1.PodTemplateSpec) (*unstructured.Unstructured, error) {
	b, err := json.Marshal(pod)
	if err != nil {
		return nil, err
	}
	var pt map[string]any
	if err := json.Unmarshal(b, &pt); err != nil {
		return nil, err
	}
	if md, ok := pt["metadata"].(map[string]any); ok {
		delete(md, "creationTimestamp")
	}
	u := &unstructured.Unstructured{Object: map[string]any{
		"spec": map[string]any{"networkPolicyManagement": "Unmanaged", "podTemplate": pt},
	}}
	u.SetGroupVersionKind(TemplateGVK)
	u.SetName(name)
	u.SetNamespace(ns)
	u.SetOwnerReferences([]metav1.OwnerReference{owner})
	return u, nil
}

// WarmPool is the empty SandboxWarmPool naming sb's template. It never
// holds a VM: agent-sandbox's claim must name a pool, and from an empty one
// it creates the Sandbox cold.
func WarmPool(sb *v1alpha1.Sandbox) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{
		"spec": map[string]any{"replicas": int64(0), "sandboxTemplateRef": map[string]any{"name": BackendName(sb.UID)}},
	}}
	u.SetGroupVersionKind(WarmPoolGVK)
	u.SetName(BackendName(sb.UID))
	u.SetNamespace(sb.Namespace)
	u.SetOwnerReferences([]metav1.OwnerReference{OwnerRef(sb)})
	return u
}

// Controls reports whether o's controller is sb, by UID.
func Controls(sb *v1alpha1.Sandbox, o metav1.Object) bool {
	ref := metav1.GetControllerOfNoCopy(o)
	if ref == nil || ref.UID == "" || ref.UID != sb.UID || ref.Kind != "Sandbox" || ref.Name != sb.Name {
		return false
	}
	gv, err := schema.ParseGroupVersion(ref.APIVersion)
	return err == nil && gv.Group == v1alpha1.GroupVersion.Group
}
