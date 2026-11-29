package sandboxcli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	authorizationv1 "k8s.io/api/authorization/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/ingresspolicy"
	"github.com/samueltorres/boxe/internal/policy"
)

const defaultTimeout = 5 * time.Minute

// createFlags defines create's flags. TestCreateFlagSet lists them: none
// may set labels, annotations, a policy or anything else the claim's pod
// would carry.
func createFlags(env Env) (f *flags, template *string, noWait *bool, timeout *time.Duration) {
	f = newFlags(env, "create", "<name> --template <template> [-n <namespace>] [--no-wait] [--timeout <duration>]").withOutput()
	template = f.fs.String("template", "", "the SandboxTemplate to claim from (required): it decides the Sandbox's labels and so its policies.")
	noWait = f.fs.Bool("no-wait", false, "return once the claim is created, without waiting for the Sandbox.")
	timeout = f.fs.Duration("timeout", defaultTimeout, "how long to wait for the Sandbox to be bound and its certificate issued.")
	return f, template, noWait, timeout
}

func runCreate(args []string, env Env) error {
	f, template, noWait, timeout := createFlags(env)
	pos, after, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(after) > 0 {
		return errUsage{"create takes no command"}
	}
	name, err := oneName(pos, "Sandbox name")
	if err != nil {
		return err
	}
	if *template == "" {
		return errUsage{"--template is required"}
	}
	if *timeout <= 0 {
		return errUsage{"--timeout must be positive"}
	}
	c, ns, err := f.connect(env)
	if err != nil {
		return err
	}
	ctx, cancel := background()
	defer cancel()

	// The same check boxe-controller makes before it claims, so a typo
	// fails here, with the reason, rather than as a Failed status.
	pool, err := resolvePool(ctx, c, ns, *template)
	if err != nil {
		return err
	}
	// P8.1: a boxe Sandbox, never a claim. Only the template is set: no
	// labels, annotations (the creator stamp is the API server's) or pod
	// metadata, and the spec has no field for them.
	sb := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": BoxeSandboxGVR.GroupVersion().String(),
		"kind":       KindBoxeSandbox,
		"metadata":   map[string]any{"name": name, "namespace": ns},
		"spec":       map[string]any{"template": *template},
	}}
	if _, err := c.Dynamic.Resource(BoxeSandboxGVR).Namespace(ns).Create(ctx, sb, metav1.CreateOptions{FieldManager: "boxectl"}); err != nil {
		return refused(err, ns, name)
	}
	fmt.Fprintf(env.Stderr, "Sandbox %s/%s created from template %s (warm pool %s)\n", ns, name, *template, pool)
	if *noWait {
		return nil
	}

	fmt.Fprintf(env.Stderr, "waiting up to %s for the Sandbox to be bound and its certificate issued\n", *timeout)
	wctx, wcancel := context.WithTimeout(ctx, *timeout)
	defer wcancel()
	var last Summary
	for {
		got, err := c.getBoxe(wctx, ns, name)
		switch {
		case err == nil:
			last = SummaryOfSandbox(got, env.Now())
			if ready(last) {
				return printSummary(env, f, last)
			}
			if cond := claimFailed(last); cond != nil && got.Status.ObservedGeneration >= got.Generation {
				_ = printSummary(env, f, last)
				return fmt.Errorf("boxe-controller made no claim for Sandbox %s/%s (%s): %s; the Sandbox stays (boxectl sandbox delete %s -n %s removes it)",
					ns, name, cond.Reason, cond.Message, name, ns)
			}
		case apierrors.IsNotFound(err):
			return fmt.Errorf("Sandbox %s/%s disappeared while waiting", ns, name)
		case wctx.Err() == nil && isPermanentAPI(err):
			return fmt.Errorf("reading Sandbox %s/%s: %v", ns, name, shortErr(err))
		}
		select {
		case <-wctx.Done():
			if ctx.Err() != nil {
				return errors.New("interrupted; the Sandbox stays")
			}
			if last.Name != "" {
				_ = printSummary(env, f, last)
			}
			return fmt.Errorf("timed out after %s waiting for %s; the Sandbox stays (boxectl sandbox delete %s -n %s removes it)",
				*timeout, pending(last), name, ns)
		case <-time.After(env.PollInterval):
		}
	}
}

// pending names what create is still waiting for.
func pending(s Summary) string {
	switch {
	case s.Name == "":
		return "the Sandbox to be readable"
	case s.State == "NotReported":
		return "boxe-controller to report on the Sandbox"
	case !s.Bound:
		return "the claim to be bound to a Sandbox"
	default:
		return "boxe-node to record the Sandbox Certificate"
	}
}

func isPermanentAPI(err error) bool {
	return apierrors.IsForbidden(err) || apierrors.IsUnauthorized(err)
}

// resolvePool finds the SandboxWarmPool a claim for template names: in this
// agent-sandbox version a claim refers to a warm pool, which refers to its
// template.
//
// DECISION(P5.5): --template names the SandboxTemplate, the object an
// admin makes per kind of Sandbox. The claim names the one warm pool in the
// namespace that serves it; when several do, the one named after the
// template, else create refuses rather than guess.
func resolvePool(ctx context.Context, c *Clients, ns, template string) (string, error) {
	if _, err := c.Dynamic.Resource(templateGVR).Namespace(ns).Get(ctx, template, metav1.GetOptions{}); err != nil {
		if apierrors.IsNotFound(err) {
			return "", errTemplateMissing{fmt.Sprintf("SandboxTemplate %q does not exist in namespace %s (boxectl sandbox templates -n %s lists the ones you can claim)", template, ns, ns)}
		}
		return "", fmt.Errorf("reading SandboxTemplate %q in %s: %v", template, ns, shortErr(err))
	}
	l, err := c.Dynamic.Resource(poolGVR).Namespace(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		return "", fmt.Errorf("reading SandboxWarmPools in %s: %v", ns, shortErr(err))
	}
	var pools []string
	for i := range l.Items {
		if poolTemplate(&l.Items[i]) == template {
			pools = append(pools, l.Items[i].GetName())
		}
	}
	sort.Strings(pools)
	switch {
	case len(pools) == 0:
		return "", fmt.Errorf("SandboxTemplate %q in %s is not claimable: no SandboxWarmPool serves it", template, ns)
	case len(pools) == 1:
		return pools[0], nil
	case slices.Contains(pools, template):
		return template, nil
	}
	return "", fmt.Errorf("SandboxTemplate %q in %s is served by several warm pools (%s) and none is named after it", template, ns, strings.Join(pools, ", "))
}

// refused explains a refused create with the API server's own reason.
func refused(err error, ns, name string) error {
	msg := err.Error()
	if s, ok := err.(apierrors.APIStatus); ok && s.Status().Message != "" {
		msg = s.Status().Message
	}
	switch {
	case apierrors.IsAlreadyExists(err):
		return fmt.Errorf("a Sandbox named %q already exists in %s", name, ns)
	case strings.Contains(msg, "ValidatingAdmissionPolicy") || strings.Contains(msg, "MutatingAdmissionPolicy") ||
		strings.Contains(msg, "admission webhook") || strings.Contains(msg, "denied request") || strings.Contains(msg, "denied the request"):
		return fmt.Errorf("admission refused the Sandbox: %s", msg)
	case apierrors.IsForbidden(err):
		return fmt.Errorf("not allowed to create Sandboxes (%s) in %s: %s", BoxeSandboxGVR.GroupResource(), ns, msg)
	case apierrors.IsInvalid(err):
		return fmt.Errorf("the API server refused the Sandbox as invalid: %s", msg)
	case meta.IsNoMatchError(err) || apierrors.IsNotFound(err):
		return fmt.Errorf("this cluster has no boxe Sandbox kind (%s): install boxe's CRDs", BoxeSandboxGVR.GroupResource())
	}
	return fmt.Errorf("creating Sandbox %s/%s: %s", ns, name, msg)
}

// DECISION(P8.1): get, list, delete, shell and exec take a name that is a
// boxe Sandbox's, or, when there is none of that name, a SandboxClaim's
// written directly (D100 keeps direct claims working). A boxe Sandbox's
// summary is its status, as boxe-controller wrote it; a direct claim's is
// computed by boxectl from the cluster's objects, as before P8.1.
func runGet(args []string, env Env) error {
	f := newFlags(env, "get", "<name> [-n <namespace>] [-o text|json]").withOutput()
	pos, after, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(after) > 0 {
		return errUsage{"get takes no command"}
	}
	name, err := oneName(pos, "Sandbox name")
	if err != nil {
		return err
	}
	c, ns, err := f.connect(env)
	if err != nil {
		return err
	}
	ctx, cancel := background()
	defer cancel()
	sb, err := c.getBoxe(ctx, ns, name)
	switch {
	case err == nil:
		return printSummary(env, f, SummaryOfSandbox(sb, env.Now()))
	case !noBoxe(err):
		return fmt.Errorf("reading Sandbox %s/%s: %v", ns, name, shortErr(err))
	}
	o, err := c.gather(ctx, ns, name)
	if err != nil {
		return claimErr(err, ns, name)
	}
	return printSummary(env, f, Summarize(o, f.site(ctx, c), env.Now()))
}

func claimErr(err error, ns, name string) error {
	if apierrors.IsNotFound(err) {
		return fmt.Errorf("no Sandbox or SandboxClaim %q in namespace %s", name, ns)
	}
	return fmt.Errorf("reading SandboxClaim %s/%s: %v", ns, name, shortErr(err))
}

func runList(args []string, env Env) error {
	f := newFlags(env, "list", "[-n <namespace>] [-o text|json]").withOutput()
	pos, after, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) > 0 || len(after) > 0 {
		return errUsage{"list takes no arguments"}
	}
	c, ns, err := f.connect(env)
	if err != nil {
		return err
	}
	ctx, cancel := background()
	defer cancel()
	var out []Summary
	boxes, err := c.Dynamic.Resource(BoxeSandboxGVR).Namespace(ns).List(ctx, metav1.ListOptions{})
	switch {
	case err == nil:
		for i := range boxes.Items {
			var sb v1alpha1.Sandbox
			if err := runtime.DefaultUnstructuredConverter.FromUnstructured(boxes.Items[i].Object, &sb); err != nil {
				return fmt.Errorf("Sandbox %s: %w", boxes.Items[i].GetName(), err)
			}
			out = append(out, SummaryOfSandbox(&sb, env.Now()))
		}
	case !noBoxe(err):
		return fmt.Errorf("listing Sandboxes in %s: %v", ns, shortErr(err))
	}
	// Claims written directly. A user with no rights on claims has none
	// (D105 makes claim create opt-in), so a refusal lists none.
	l, err := c.Dynamic.Resource(claimGVR).Namespace(ns).List(ctx, metav1.ListOptions{})
	switch {
	case err == nil:
	case isPermanentAPI(err) || noBoxe(err):
		l = &unstructured.UnstructuredList{}
	default:
		return fmt.Errorf("listing SandboxClaims in %s: %v", ns, shortErr(err))
	}
	var claims []*unstructured.Unstructured
	for i := range l.Items {
		if !ownedByBoxe(l.Items[i].GetOwnerReferences()) {
			claims = append(claims, &l.Items[i])
		}
	}
	if len(claims) > 0 {
		d := c.namespaceData(ctx, ns, claims)
		st := f.site(ctx, c)
		for _, u := range claims {
			out = append(out, Summarize(d.observe(u), st, env.Now()))
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	if f.json() {
		if out == nil {
			out = []Summary{}
		}
		return writeJSON(env.Stdout, out)
	}
	printList(env.Stdout, ns, out)
	return nil
}

func runDelete(args []string, env Env) error {
	f := newFlags(env, "delete", "<name> [-n <namespace>] [--no-wait] [--timeout <duration>]")
	noWait := f.fs.Bool("no-wait", false, "return once the deletion is accepted.")
	timeout := f.fs.Duration("timeout", 2*time.Minute, "how long to wait for the Sandbox and its claim to be gone.")
	pos, after, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(after) > 0 {
		return errUsage{"delete takes no command"}
	}
	name, err := oneName(pos, "Sandbox name")
	if err != nil {
		return err
	}
	if *timeout <= 0 {
		return errUsage{"--timeout must be positive"}
	}
	c, ns, err := f.connect(env)
	if err != nil {
		return err
	}
	ctx, cancel := background()
	defer cancel()
	// A boxe Sandbox is deleted in the foreground: it is gone only once
	// the claim it owns is, so waiting for it waits for the claim, even
	// for a user who may not read claims.
	gvr, kind := BoxeSandboxGVR, "Sandbox"
	fg := metav1.DeletePropagationForeground
	err = c.Dynamic.Resource(gvr).Namespace(ns).Delete(ctx, name, metav1.DeleteOptions{PropagationPolicy: &fg})
	if err != nil && noBoxe(err) {
		gvr, kind = claimGVR, "SandboxClaim"
		bg := metav1.DeletePropagationBackground
		err = c.Dynamic.Resource(gvr).Namespace(ns).Delete(ctx, name, metav1.DeleteOptions{PropagationPolicy: &bg})
	}
	if err != nil {
		if apierrors.IsNotFound(err) {
			return fmt.Errorf("no Sandbox or SandboxClaim %q in namespace %s", name, ns)
		}
		return fmt.Errorf("deleting %s %s/%s: %v", kind, ns, name, shortErr(err))
	}
	if !*noWait {
		wctx, wcancel := context.WithTimeout(ctx, *timeout)
		defer wcancel()
		for {
			_, err := c.Dynamic.Resource(gvr).Namespace(ns).Get(wctx, name, metav1.GetOptions{})
			if apierrors.IsNotFound(err) {
				break
			}
			select {
			case <-wctx.Done():
				return fmt.Errorf("timed out after %s waiting for %s %s/%s to be gone", *timeout, kind, ns, name)
			case <-time.After(env.PollInterval):
			}
		}
	}
	fmt.Fprintf(env.Stdout, "%s %s/%s deleted\n", kind, ns, name)
	return nil
}

// TemplateSummary is one claimable template in templates' output.
type TemplateSummary struct {
	Name            string            `json:"name"`
	WarmPools       []string          `json:"warmPools"`
	Labels          map[string]string `json:"labels"`
	Ports           []int32           `json:"ports"`
	EgressPolicies  []PolicyStatus    `json:"egressPolicies"`
	IngressPolicies []PolicyStatus    `json:"ingressPolicies"`
	Warnings        []string          `json:"warnings"`
}

// Templates is templates' output.
type Templates struct {
	Namespace string `json:"namespace"`
	// CanCreate is whether the API server says you may create boxe Sandboxes
	// here; nil when it could not be asked.
	CanCreate *bool             `json:"canCreate,omitempty"`
	Templates []TemplateSummary `json:"templates"`
	Warnings  []string          `json:"warnings"`
}

func runTemplates(args []string, env Env) error {
	f := newFlags(env, "templates", "[-n <namespace>] [-o text|json]").withOutput()
	pos, after, err := f.parse(args)
	if err != nil {
		return err
	}
	if len(pos) > 0 || len(after) > 0 {
		return errUsage{"templates takes no arguments"}
	}
	c, ns, err := f.connect(env)
	if err != nil {
		return err
	}
	ctx, cancel := background()
	defer cancel()
	tl, err := c.Dynamic.Resource(templateGVR).Namespace(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("listing SandboxTemplates in %s: %v", ns, shortErr(err))
	}
	pl, err := c.Dynamic.Resource(poolGVR).Namespace(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("listing SandboxWarmPools in %s: %v", ns, shortErr(err))
	}
	out := Templates{Namespace: ns, Templates: []TemplateSummary{}, Warnings: []string{}}
	if r, err := c.Kube.AuthorizationV1().SelfSubjectAccessReviews().Create(ctx, &authorizationv1.SelfSubjectAccessReview{
		Spec: authorizationv1.SelfSubjectAccessReviewSpec{ResourceAttributes: &authorizationv1.ResourceAttributes{
			Namespace: ns, Verb: "create", Group: BoxeSandboxGVR.Group, Resource: BoxeSandboxGVR.Resource,
		}},
	}, metav1.CreateOptions{}); err == nil {
		ok := r.Status.Allowed
		out.CanCreate = &ok
	}
	egress, egressErr := listTyped[v1alpha1.EgressPolicy](ctx, c, egressGVR, ns)
	ingressPols, ingressErr := listTyped[v1alpha1.IngressPolicy](ctx, c, ingressGVR, ns)
	if egressErr != nil {
		out.Warnings = append(out.Warnings, fmt.Sprintf(warnEgressUnreadable, ns, egressErr))
	}
	if ingressErr != nil {
		out.Warnings = append(out.Warnings, fmt.Sprintf(warnIngressUnreadable, ns, ingressErr))
	}
	pools := map[string][]string{}
	for i := range pl.Items {
		t := poolTemplate(&pl.Items[i])
		pools[t] = append(pools[t], pl.Items[i].GetName())
	}
	for i := range tl.Items {
		t := readTemplate(&tl.Items[i])
		if len(pools[t.Name]) == 0 {
			continue // not claimable: no warm pool serves it
		}
		ts := TemplateSummary{Name: t.Name, WarmPools: pools[t.Name], Labels: selectionOnly(t.Labels), Ports: t.Ports,
			EgressPolicies: []PolicyStatus{}, IngressPolicies: []PolicyStatus{}, Warnings: []string{}}
		sort.Strings(ts.WarmPools)
		if ts.Ports == nil {
			ts.Ports = []int32{}
		}
		if egressErr == nil {
			sel, errs := policy.Select(egress, ns, ts.Labels)
			for _, err := range errs {
				ts.Warnings = append(ts.Warnings, err.Error())
			}
			for _, p := range sel {
				ps := egressStatus(p)
				ts.EgressPolicies = append(ts.EgressPolicies, ps)
				if ps.Accepted == string(metav1.ConditionFalse) {
					ts.Warnings = append(ts.Warnings, fmt.Sprintf(warnEgressNotAccepted, p.Name, reasonText(ps)))
				}
			}
			if len(sel) == 0 {
				ts.Warnings = append(ts.Warnings, warnNoEgress)
			}
		}
		if ingressErr == nil {
			sel, invalid := ingresspolicy.Select(ingressPols, ns, ts.Labels)
			for i, p := range sel {
				ps := ingressStatus(p, invalid[i])
				ts.IngressPolicies = append(ts.IngressPolicies, ps)
				if ps.Accepted != string(metav1.ConditionTrue) {
					ts.Warnings = append(ts.Warnings, fmt.Sprintf(warnIngressNotAccept, p.Name, reasonText(ps)))
				}
			}
			if len(sel) == 0 && len(ts.Ports) > 0 {
				ts.Warnings = append(ts.Warnings, warnNoIngress)
			}
		}
		out.Templates = append(out.Templates, ts)
	}
	sort.Slice(out.Templates, func(i, j int) bool { return out.Templates[i].Name < out.Templates[j].Name })
	if f.json() {
		return writeJSON(env.Stdout, out)
	}
	printTemplates(env.Stdout, out)
	return nil
}
