package sandboxcli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"text/tabwriter"

	authorizationv1 "k8s.io/api/authorization/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/ingresspolicy"
	"github.com/samueltorres/boxe/internal/policy"
	"github.com/samueltorres/boxe/internal/sandboxrender"
)

// ClassGVR is the SandboxClass (P8.4), cluster-scoped.
var ClassGVR = v1alpha1.GroupVersion.WithResource("sandboxclasses")

// CreateRequest is what a person chooses for a new Sandbox (D115): a class
// and, inside its bounds, an image, the container's command and arguments,
// added environment variables, a size, and the TCP ports it declares
// (Q216). Nothing else: no labels, annotations, security or policy.
type CreateRequest struct {
	Namespace string            `json:"namespace"`
	Name      string            `json:"name"`
	Class     string            `json:"className"`
	Image     string            `json:"image,omitempty"`
	Command   []string          `json:"command,omitempty"`
	Args      []string          `json:"args,omitempty"`
	Env       []v1alpha1.EnvVar `json:"env,omitempty"`
	CPU       string            `json:"cpu,omitempty"`
	Memory    string            `json:"memory,omitempty"`
	Ports     []v1alpha1.Port   `json:"ports,omitempty"`
}

// Spec is the boxe Sandbox spec the request asks for.
func (r CreateRequest) Spec() v1alpha1.SandboxSpec {
	s := v1alpha1.SandboxSpec{ClassName: r.Class, Image: r.Image, Env: r.Env, Ports: r.Ports}
	for _, a := range r.Command {
		s.Command = append(s.Command, v1alpha1.CommandArg(a))
	}
	for _, a := range r.Args {
		s.Args = append(s.Args, v1alpha1.CommandArg(a))
	}
	if r.CPU != "" || r.Memory != "" {
		s.Resources = &v1alpha1.ResourcesMax{}
		if r.CPU != "" {
			q := v1alpha1.Quantity(r.CPU)
			s.Resources.CPU = &q
		}
		if r.Memory != "" {
			q := v1alpha1.Quantity(r.Memory)
			s.Resources.Memory = &q
		}
	}
	return s
}

// ReadClass reads SandboxClass name with the user's credentials.
func (c *Clients) ReadClass(ctx context.Context, name string) (*v1alpha1.SandboxClass, error) {
	u, err := c.Dynamic.Resource(ClassGVR).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	var cl v1alpha1.SandboxClass
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &cl); err != nil {
		return nil, fmt.Errorf("SandboxClass %s: %w", name, err)
	}
	return &cl, nil
}

// precheck makes the checks boxe-controller makes before it renders, as far
// as the user can read the class, so a typo or an out-of-bounds choice
// fails here with the reason rather than as a Failed status. It only takes
// away: when the class cannot be read it says nothing, and boxe-controller
// decides.
func (c *Clients) precheck(ctx context.Context, r CreateRequest) *APIError {
	cl, err := c.ReadClass(ctx, r.Class)
	switch {
	case apierrors.IsNotFound(err):
		return &APIError{Reason: v1alpha1.ReasonClassNotFound, Field: "className",
			Message: fmt.Sprintf("SandboxClass %q does not exist (boxectl sandbox classes -n %s lists the ones you may use)", r.Class, r.Namespace)}
	case err != nil:
		return nil
	}
	if cond := meta.FindStatusCondition(cl.Status.Conditions, v1alpha1.ConditionAccepted); cond != nil &&
		cond.Status == metav1.ConditionFalse && cond.ObservedGeneration == cl.Generation {
		return &APIError{Reason: v1alpha1.ReasonClassNotAccepted, Field: "className",
			Message: fmt.Sprintf("SandboxClass %s is not accepted (%s): %s", cl.Name, cond.Reason, cond.Message)}
	}
	sb := &v1alpha1.Sandbox{ObjectMeta: metav1.ObjectMeta{Name: r.Name, Namespace: r.Namespace}, Spec: r.Spec()}
	if _, ref := sandboxrender.Resolve(cl, sb); ref != nil {
		field := map[string]string{v1alpha1.ReasonImageNotAllowed: "image", v1alpha1.ReasonResourcesNotAllowed: "resources",
			v1alpha1.ReasonEnvNotAllowed: "env", v1alpha1.ReasonPortsNotAllowed: "ports"}[ref.Reason]
		if field == "" {
			field = "className"
		}
		return &APIError{Reason: ref.Reason, Field: field, Message: ref.Reason + ": " + ref.Message}
	}
	return nil
}

// CreateSandbox writes a boxe Sandbox for r as the user, as boxectl sandbox
// create does. It does not wait for the Sandbox. Errors are written for a
// person.
func (c *Clients) CreateSandbox(ctx context.Context, r CreateRequest) error {
	if r.Class == "" {
		return &APIError{Reason: "Invalid", Field: "className", Message: "choose a SandboxClass"}
	}
	if err := c.precheck(ctx, r); err != nil {
		return err
	}
	spec, err := runtime.DefaultUnstructuredConverter.ToUnstructured(ptrTo(r.Spec()))
	if err != nil {
		return err
	}
	// A boxe Sandbox, never a claim. Only the spec is set: no labels,
	// annotations (the creator stamp is the API server's) or pod metadata,
	// and the spec has no field for them.
	sb := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": BoxeSandboxGVR.GroupVersion().String(),
		"kind":       KindBoxeSandbox,
		"metadata":   map[string]any{"name": r.Name, "namespace": r.Namespace},
		"spec":       spec,
	}}
	if _, err := c.Dynamic.Resource(BoxeSandboxGVR).Namespace(r.Namespace).Create(ctx, sb, metav1.CreateOptions{FieldManager: "boxectl"}); err != nil {
		return &APIError{Err: err, Message: refused(err, r.Namespace, r.Name).Error()}
	}
	return nil
}

func ptrTo[T any](v T) *T { return &v }

// ClassSummary is one SandboxClass in classes' output: what a Sandbox of it
// gets, and the policies that would select it in the namespace.
type ClassSummary struct {
	Name         string   `json:"name"`
	RuntimeClass string   `json:"runtimeClassName"`
	Level        string   `json:"level"`
	Capabilities []string `json:"addCapabilities"`
	Image        string   `json:"image"`
	// AllowedImages is the class's image.allowed; ["*"] is any image, and
	// none is the default only.
	AllowedImages []string          `json:"allowedImages"`
	CPU           string            `json:"cpu"`
	Memory        string            `json:"memory"`
	MaxCPU        string            `json:"maxCPU"`
	MaxMemory     string            `json:"maxMemory"`
	Labels        map[string]string `json:"labels"`
	// RunAsUser and RunAsGroup are the UID and GID agent code runs as, at
	// level NonRoot only (Q215); 0 at the other levels, which run as root.
	RunAsUser  int64    `json:"runAsUser,omitempty"`
	RunAsGroup int64    `json:"runAsGroup,omitempty"`
	Env        []string `json:"env"`
	Disk       string   `json:"disk,omitempty"`
	// Accepted is the class's Accepted condition: True, False or Unknown.
	Accepted        string         `json:"accepted"`
	AcceptedMessage string         `json:"acceptedMessage,omitempty"`
	EgressPolicies  []PolicyStatus `json:"egressPolicies"`
	IngressPolicies []PolicyStatus `json:"ingressPolicies"`
	Warnings        []string       `json:"warnings"`
}

// Classes is classes' output.
type Classes struct {
	Namespace string `json:"namespace"`
	// CanCreate is whether the API server says you may create boxe
	// Sandboxes here; nil when it could not be asked.
	CanCreate *bool          `json:"canCreate,omitempty"`
	Classes   []ClassSummary `json:"classes"`
	Warnings  []string       `json:"warnings"`
}

// SummarizeClass is what a Sandbox of cl gets. Its labels are the ones the
// rendered pod carries (the class's, plus boxe.dev/class).
func SummarizeClass(cl *v1alpha1.SandboxClass) ClassSummary {
	s := ClassSummary{Name: cl.Name, RuntimeClass: cl.Spec.RuntimeClassName, Level: string(sandboxrender.Level(cl)),
		Capabilities: []string{}, Image: cl.Spec.Image.Default, AllowedImages: []string{},
		CPU: string(cl.Spec.Resources.Default.CPU), Memory: string(cl.Spec.Resources.Default.Memory),
		Labels: map[string]string{sandboxrender.LabelClass: cl.Name}, Env: []string{},
		Accepted: string(metav1.ConditionUnknown), EgressPolicies: []PolicyStatus{}, IngressPolicies: []PolicyStatus{}, Warnings: []string{}}
	s.MaxCPU, s.MaxMemory = s.CPU, s.Memory
	if m := cl.Spec.Resources.Max; m != nil {
		if m.CPU != nil {
			s.MaxCPU = string(*m.CPU)
		}
		if m.Memory != nil {
			s.MaxMemory = string(*m.Memory)
		}
	}
	if sec := cl.Spec.Security; sec != nil {
		for _, c := range sec.AddCapabilities {
			s.Capabilities = append(s.Capabilities, string(c))
		}
	}
	for _, a := range cl.Spec.Image.Allowed {
		s.AllowedImages = append(s.AllowedImages, string(a))
	}
	for k, v := range cl.Spec.Labels {
		s.Labels[k] = string(v)
	}
	if sandboxrender.Level(cl) == v1alpha1.SecurityNonRoot {
		s.RunAsUser, s.RunAsGroup = sandboxrender.IDs(cl)
	}
	for _, e := range cl.Spec.Env {
		s.Env = append(s.Env, e.Name)
	}
	if d := cl.Spec.Disk; d != nil {
		s.Disk = string(d.Size) + " at " + d.MountPath
	}
	if c := meta.FindStatusCondition(cl.Status.Conditions, v1alpha1.ConditionAccepted); c != nil && c.ObservedGeneration == cl.Generation {
		s.Accepted = string(c.Status)
		if c.Status != metav1.ConditionTrue {
			s.AcceptedMessage = c.Message
			s.Warnings = append(s.Warnings, fmt.Sprintf("the class is not accepted (%s): %s; boxe-controller makes no Sandbox of it", c.Reason, c.Message))
		}
	} else {
		s.Warnings = append(s.Warnings, "boxe-controller has not reported on this class's current generation")
	}
	return s
}

// ListClasses lists the SandboxClasses the user may use in ns (D113: the
// verb use on the class, asked of the API server), each with the policies
// of ns that would select its Sandboxes. When the API server cannot be
// asked, every class is listed and a warning says so.
func (c *Clients) ListClasses(ctx context.Context, ns string) (Classes, error) {
	out := Classes{Namespace: ns, Classes: []ClassSummary{}, Warnings: []string{}}
	l, err := c.Dynamic.Resource(ClassGVR).List(ctx, metav1.ListOptions{})
	if err != nil {
		if meta.IsNoMatchError(err) || apierrors.IsNotFound(err) {
			return out, &APIError{Err: err, Message: "this cluster has no SandboxClass kind (sandboxclasses.boxe.samueltorres.github.io): install boxe's CRDs"}
		}
		return out, &APIError{Err: err, Message: fmt.Sprintf("listing SandboxClasses: %v", shortErr(err))}
	}
	if ok, err := c.can(ctx, authorizationv1.ResourceAttributes{Namespace: ns, Verb: "create", Group: BoxeSandboxGVR.Group, Resource: BoxeSandboxGVR.Resource}); err == nil {
		out.CanCreate = &ok
	}
	egress, egressBad, egressErr := c.listEgress(ctx, ns)
	ingressPols, ingressBad, ingressErr := c.listIngress(ctx, ns)
	if egressErr != nil {
		out.Warnings = append(out.Warnings, fmt.Sprintf(warnEgressUnreadable, ns, egressErr))
	}
	if ingressErr != nil {
		out.Warnings = append(out.Warnings, fmt.Sprintf(warnIngressUnreadable, ns, ingressErr))
	}
	unasked := false
	for i := range l.Items {
		var cl v1alpha1.SandboxClass
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(l.Items[i].Object, &cl); err != nil {
			out.Warnings = append(out.Warnings, fmt.Sprintf("SandboxClass %s does not decode: %v", l.Items[i].GetName(), err))
			continue
		}
		ok, err := c.can(ctx, authorizationv1.ResourceAttributes{Namespace: ns, Verb: "use", Group: ClassGVR.Group, Resource: ClassGVR.Resource, Name: cl.Name})
		switch {
		case err != nil:
			unasked = true
		case !ok:
			continue
		}
		s := SummarizeClass(&cl)
		if egressErr == nil {
			sel, errs := policy.Select(egress, ns, s.Labels)
			for _, err := range errs {
				s.Warnings = append(s.Warnings, err.Error())
			}
			for _, p := range sel {
				ps := egressStatus(p, egressBad[policy.PolicyRef{Namespace: p.Namespace, Name: p.Name}])
				s.EgressPolicies = append(s.EgressPolicies, ps)
				if ps.Accepted == string(metav1.ConditionFalse) {
					s.Warnings = append(s.Warnings, fmt.Sprintf(warnEgressNotAccepted, p.Name, reasonText(ps)))
				}
			}
			if len(sel) == 0 {
				s.Warnings = append(s.Warnings, warnNoEgress)
			}
		}
		if ingressErr == nil {
			sel, invalid := ingresspolicy.Select(ingressPols, ns, s.Labels)
			for i, p := range sel {
				ps := ingressStatus(p, errors.Join(ingressBad[ingresspolicy.PolicyRef{Namespace: p.Namespace, Name: p.Name}], invalid[i]))
				s.IngressPolicies = append(s.IngressPolicies, ps)
				if ps.Accepted != string(metav1.ConditionTrue) {
					s.Warnings = append(s.Warnings, fmt.Sprintf(warnIngressNotAccept, p.Name, reasonText(ps)))
				}
			}
		}
		out.Classes = append(out.Classes, s)
	}
	if unasked {
		out.Warnings = append(out.Warnings, "the API server could not be asked which classes you may use here; every class is listed")
	}
	sort.Slice(out.Classes, func(i, j int) bool { return out.Classes[i].Name < out.Classes[j].Name })
	return out, nil
}

func (c *Clients) can(ctx context.Context, ra authorizationv1.ResourceAttributes) (bool, error) {
	r, err := c.Kube.AuthorizationV1().SelfSubjectAccessReviews().Create(ctx, &authorizationv1.SelfSubjectAccessReview{
		Spec: authorizationv1.SelfSubjectAccessReviewSpec{ResourceAttributes: &ra}}, metav1.CreateOptions{})
	if err != nil {
		return false, err
	}
	return r.Status.Allowed, nil
}

func runClasses(args []string, env Env) error {
	f := newFlags(env, "classes", "[-n <namespace>] [-o text|json]").withOutput()
	pos, after, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) > 0 || len(after) > 0 {
		return errUsage{"classes takes no arguments"}
	}
	c, ns, err := f.connect(env)
	if err != nil {
		return err
	}
	ctx, cancel := background()
	defer cancel()
	out, err := c.ListClasses(ctx, ns)
	if err != nil {
		return err
	}
	if f.json() {
		return writeJSON(env.Stdout, out)
	}
	printClasses(env.Stdout, out)
	return nil
}

func printClasses(w io.Writer, cs Classes) {
	if cs.CanCreate != nil && !*cs.CanCreate {
		fmt.Fprintf(w, "You may not create Sandboxes (sandboxes.boxe.samueltorres.github.io) in namespace %s.\n\n", cs.Namespace)
	}
	if len(cs.Classes) == 0 {
		fmt.Fprintf(w, "No SandboxClasses you may use in namespace %s.\n", cs.Namespace)
		writeWarnings(w, cs.Warnings)
		return
	}
	for i, s := range cs.Classes {
		if i > 0 {
			fmt.Fprintln(w)
		}
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		fmt.Fprintf(tw, "Class:\t%s (%s, RuntimeClass %s)\n", s.Name, s.Level, s.RuntimeClass)
		if s.RunAsUser != 0 {
			fmt.Fprintf(tw, "Runs as:\tUID %d, GID %d\n", s.RunAsUser, s.RunAsGroup)
		}
		if len(s.Capabilities) > 0 {
			fmt.Fprintf(tw, "Capabilities:\t+%s\n", strings.Join(s.Capabilities, ",+"))
		}
		images := "the default only"
		if len(s.AllowedImages) > 0 {
			images = strings.Join(s.AllowedImages, ", ")
			if images == "*" {
				images = "any"
			}
		}
		fmt.Fprintf(tw, "Image:\t%s (also allowed: %s)\n", s.Image, images)
		fmt.Fprintf(tw, "Size:\t%s CPU, %s memory (at most %s CPU, %s)\n", s.CPU, s.Memory, s.MaxCPU, s.MaxMemory)
		if s.Disk != "" {
			fmt.Fprintf(tw, "Disk:\t%s\n", s.Disk)
		}
		fmt.Fprintf(tw, "Labels:\t%s\n", labelsText(s.Labels))
		if len(s.Env) > 0 {
			fmt.Fprintf(tw, "Env:\t%s (fixed by the class)\n", strings.Join(slices.Sorted(slices.Values(s.Env)), ","))
		}
		fmt.Fprintf(tw, "Accepted:\t%s\n", s.Accepted)
		_ = tw.Flush()
		fmt.Fprintln(w, "Egress Policies:")
		writePolicies(w, s.EgressPolicies, true)
		fmt.Fprintln(w, "Ingress Policies:")
		writePolicies(w, s.IngressPolicies, false)
		writeWarnings(w, s.Warnings)
	}
	writeWarnings(w, cs.Warnings)
}
