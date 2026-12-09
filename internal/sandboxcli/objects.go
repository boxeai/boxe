package sandboxcli

import (
	"context"
	"fmt"
	"sort"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/certrecord"
	"github.com/boxeai/boxe/internal/ingresspolicy"
	"github.com/boxeai/boxe/internal/policy"
	"github.com/boxeai/boxe/internal/sandboxbinding"
)

// The resources boxectl sandbox and boxe-controller's summary read: the
// boxe Sandbox and the policies, and agent-sandbox's kinds as
// internal/sandboxbinding names them.
var (
	claimGVR    = sandboxbinding.ClaimGVR
	templateGVR = sandboxbinding.TemplateGVR
	poolGVR     = sandboxbinding.WarmPoolGVR
	sandboxGVR  = sandboxbinding.SandboxGVR
	egressGVR   = v1alpha1.GroupVersion.WithResource("egresspolicies")
	ingressGVR  = v1alpha1.GroupVersion.WithResource("ingresspolicies")
)

// annotationCreator is the creator stamp (docs/dev/contracts/creator-stamp.md),
// ingress.AnnotationCreator.
const annotationCreator = "boxe.dev/creator"

// ListKinds maps each resource to its list kind, for the fake dynamic
// client in tests.
var ListKinds = map[schema.GroupVersionResource]string{
	claimGVR:       "SandboxClaimList",
	templateGVR:    "SandboxTemplateList",
	poolGVR:        "SandboxWarmPoolList",
	sandboxGVR:     "SandboxList",
	BoxeSandboxGVR: "SandboxList",
	ClassGVR:       "SandboxClassList",
	SandboxPoolGVR: "SandboxPoolList",
	egressGVR:      "EgressPolicyList",
	ingressGVR:     "IngressPolicyList",
}

func readClaim(u *unstructured.Unstructured) claimInfo {
	c := claimInfo{Name: u.GetName(), Namespace: u.GetNamespace(), UID: string(u.GetUID()),
		Creator: u.GetAnnotations()[annotationCreator]}
	c.WarmPool, _, _ = unstructured.NestedString(u.Object, "spec", "warmPoolRef", "name")
	c.SandboxName, _, _ = unstructured.NestedString(u.Object, "status", "sandbox", "name")
	if raw, ok, _ := unstructured.NestedSlice(u.Object, "status", "conditions"); ok {
		var conds []metav1.Condition
		for _, r := range raw {
			m, ok := r.(map[string]any)
			if !ok {
				continue
			}
			var cond metav1.Condition
			if runtime.DefaultUnstructuredConverter.FromUnstructured(m, &cond) == nil {
				conds = append(conds, cond)
			}
		}
		c.Ready = meta.FindStatusCondition(conds, "Ready")
	}
	return c
}

func readTemplate(u *unstructured.Unstructured) *templateInfo {
	t := &templateInfo{Name: u.GetName(), Labels: map[string]string{}}
	if l, ok, _ := unstructured.NestedStringMap(u.Object, "spec", "podTemplate", "metadata", "labels"); ok {
		t.Labels = l
	}
	if m, ok, _ := unstructured.NestedMap(u.Object, "spec", "podTemplate", "spec"); ok {
		var spec corev1.PodSpec
		if runtime.DefaultUnstructuredConverter.FromUnstructured(m, &spec) == nil {
			t.Ports = tcpPorts(spec.Containers)
		}
	}
	return t
}

func poolTemplate(u *unstructured.Unstructured) string {
	s, _, _ := unstructured.NestedString(u.Object, "spec", "sandboxTemplateRef", "name")
	return s
}

// gather reads a boxe Sandbox's claim and everything its summary needs. A
// claim that cannot be read is an error; anything else that cannot be read
// becomes a warning in the summary.
func (c *Clients) gather(ctx context.Context, ns, name string) (observed, error) {
	u, err := c.Dynamic.Resource(claimGVR).Namespace(ns).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return observed{}, err
	}
	o := observed{claim: readClaim(u), sandboxes: map[string]*metav1.ObjectMeta{}}
	// The pool and its template are optional context (labels before the
	// claim is bound, declared ports).
	if o.claim.WarmPool != "" {
		if p, err := c.Dynamic.Resource(poolGVR).Namespace(ns).Get(ctx, o.claim.WarmPool, metav1.GetOptions{}); err == nil {
			if t := poolTemplate(p); t != "" {
				if tu, err := c.Dynamic.Resource(templateGVR).Namespace(ns).Get(ctx, t, metav1.GetOptions{}); err == nil {
					o.template = readTemplate(tu)
				}
			}
		}
	}
	selector := sandboxbinding.LabelClaimUID + "=" + o.claim.UID
	if l, err := c.Kube.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{LabelSelector: selector}); err == nil {
		for i := range l.Items {
			p := &l.Items[i]
			o.pods = append(o.pods, p)
			if name := sandboxbinding.SandboxName(p); name != "" {
				if _, done := o.sandboxes[name]; !done {
					o.sandboxes[name] = c.sandboxMeta(ctx, ns, name)
				}
			}
		}
	}
	fs := "reason=" + certrecord.Reason
	if len(o.pods) == 1 {
		fs = certrecord.FieldSelector(o.pods[0].UID)
	}
	if l, err := c.Kube.CoreV1().Events(ns).List(ctx, metav1.ListOptions{FieldSelector: fs}); err != nil {
		o.eventsErr = err
	} else {
		o.events = l.Items
	}
	o.egress, o.egressBad, o.egressErr = c.listEgress(ctx, ns)
	o.ingress, o.ingressBad, o.ingressErr = c.listIngress(ctx, ns)
	return o, nil
}

func (c *Clients) sandboxMeta(ctx context.Context, ns, name string) *metav1.ObjectMeta {
	u, err := c.Dynamic.Resource(sandboxGVR).Namespace(ns).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return nil
	}
	m, ok := u.Object["metadata"].(map[string]any)
	if !ok {
		return nil
	}
	var om metav1.ObjectMeta
	if runtime.DefaultUnstructuredConverter.FromUnstructured(m, &om) != nil {
		return nil
	}
	return &om
}

// listEgress lists the EgressPolicies in ns, decoded as the Egress Gateway
// decodes them (policy.Decode): bad holds the problems of each that
// holds a field this build does not know, which the gateway rejects as
// Invalid. A typed decode would drop the field and present the policy as
// valid, and, for a misspelled matchLabels, as selecting every Sandbox.
func (c *Clients) listEgress(ctx context.Context, ns string) ([]*v1alpha1.EgressPolicy, map[policy.PolicyRef][]string, error) {
	l, err := c.Dynamic.Resource(egressGVR).Namespace(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, nil, shortErr(err)
	}
	objs := make([]*unstructured.Unstructured, len(l.Items))
	for i := range l.Items {
		objs[i] = &l.Items[i]
	}
	out, bad := policy.DecodeAll(objs)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, bad, nil
}

// listIngress lists the IngressPolicies in ns, decoded strictly as the
// Ingress Gateway decodes them (ingresspolicy.Decode): one that does not is
// still listed, from the fields this build knows, with its error in bad.
func (c *Clients) listIngress(ctx context.Context, ns string) ([]*v1alpha1.IngressPolicy, map[ingresspolicy.PolicyRef]error, error) {
	l, err := c.Dynamic.Resource(ingressGVR).Namespace(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, nil, shortErr(err)
	}
	out := make([]*v1alpha1.IngressPolicy, 0, len(l.Items))
	bad := map[ingresspolicy.PolicyRef]error{}
	for i := range l.Items {
		u := &l.Items[i]
		p, derr := ingresspolicy.Decode(u.Object)
		if derr != nil {
			p = &v1alpha1.IngressPolicy{}
			if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, p); err != nil {
				return nil, nil, fmt.Errorf("%s %s: %w", ingressGVR.Resource, u.GetName(), err)
			}
			bad[ingresspolicy.PolicyRef{Namespace: u.GetNamespace(), Name: u.GetName()}] = derr
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, bad, nil
}

// shortErr keeps the API server's reason for an error, without the
// request's details.
func shortErr(err error) error {
	if s, ok := err.(apierrors.APIStatus); ok {
		st := s.Status()
		if st.Reason != "" {
			return fmt.Errorf("%s: %s", st.Reason, st.Message)
		}
	}
	return err
}
