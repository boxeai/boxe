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

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/certrecord"
	"github.com/samueltorres/boxe/internal/sandboxbinding"
)

// The resources boxectl sandbox reads and writes. agent-sandbox v1beta1, as
// deploy/agent-sandbox installs it.
var (
	claimGVR    = schema.GroupVersionResource{Group: sandboxbinding.ExtensionsGroup, Version: "v1beta1", Resource: "sandboxclaims"}
	templateGVR = schema.GroupVersionResource{Group: sandboxbinding.ExtensionsGroup, Version: "v1beta1", Resource: "sandboxtemplates"}
	poolGVR     = schema.GroupVersionResource{Group: sandboxbinding.ExtensionsGroup, Version: "v1beta1", Resource: "sandboxwarmpools"}
	sandboxGVR  = schema.GroupVersionResource{Group: sandboxbinding.SandboxGroup, Version: "v1beta1", Resource: "sandboxes"}
	egressGVR   = v1alpha1.GroupVersion.WithResource("egresspolicies")
	ingressGVR  = v1alpha1.GroupVersion.WithResource("ingresspolicies")
)

// annotationCreator is the creator stamp (docs/contracts/creator-stamp.md),
// ingress.AnnotationCreator.
const annotationCreator = "boxe.dev/creator"

// ListKinds maps each resource to its list kind, for the fake dynamic
// client in tests.
var ListKinds = map[schema.GroupVersionResource]string{
	claimGVR:    "SandboxClaimList",
	templateGVR: "SandboxTemplateList",
	poolGVR:     "SandboxWarmPoolList",
	sandboxGVR:  "SandboxList",
	egressGVR:   "EgressPolicyList",
	ingressGVR:  "IngressPolicyList",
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

// gather reads one claim and everything its summary needs. A claim that
// cannot be read is an error; anything else that cannot be read becomes a
// warning in the summary.
func (c *Clients) gather(ctx context.Context, ns, name string) (observed, error) {
	u, err := c.Dynamic.Resource(claimGVR).Namespace(ns).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return observed{}, err
	}
	nsData := c.namespaceData(ctx, ns, []*unstructured.Unstructured{u})
	return nsData.observe(u), nil
}

// nsData is what list and get read once per namespace.
type nsData struct {
	pools      map[string]string // pool -> template
	templates  map[string]*templateInfo
	pods       map[string][]*corev1.Pod // claim UID -> pods
	sandboxes  map[string]*metav1.ObjectMeta
	events     []corev1.Event
	eventsErr  error
	egress     []*v1alpha1.EgressPolicy
	egressErr  error
	ingress    []*v1alpha1.IngressPolicy
	ingressErr error
}

func (c *Clients) namespaceData(ctx context.Context, ns string, claims []*unstructured.Unstructured) *nsData {
	d := &nsData{pools: map[string]string{}, templates: map[string]*templateInfo{}, pods: map[string][]*corev1.Pod{},
		sandboxes: map[string]*metav1.ObjectMeta{}}
	// Pools and templates are optional context (labels before the claim is
	// bound, declared ports); a user may not be allowed to read them.
	if l, err := c.Dynamic.Resource(poolGVR).Namespace(ns).List(ctx, metav1.ListOptions{}); err == nil {
		for i := range l.Items {
			d.pools[l.Items[i].GetName()] = poolTemplate(&l.Items[i])
		}
	}
	if l, err := c.Dynamic.Resource(templateGVR).Namespace(ns).List(ctx, metav1.ListOptions{}); err == nil {
		for i := range l.Items {
			d.templates[l.Items[i].GetName()] = readTemplate(&l.Items[i])
		}
	}
	selector := sandboxbinding.LabelClaimUID
	if len(claims) == 1 {
		selector += "=" + string(claims[0].GetUID())
	}
	if l, err := c.Kube.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{LabelSelector: selector}); err == nil {
		for i := range l.Items {
			p := &l.Items[i]
			uid := p.Labels[sandboxbinding.LabelClaimUID]
			d.pods[uid] = append(d.pods[uid], p)
			if name := sandboxbinding.SandboxName(p); name != "" {
				if _, done := d.sandboxes[name]; !done {
					d.sandboxes[name] = c.sandboxMeta(ctx, ns, name)
				}
			}
		}
	}
	fs := "reason=" + certrecord.Reason
	if len(claims) == 1 {
		if ps := d.pods[string(claims[0].GetUID())]; len(ps) == 1 {
			fs = certrecord.FieldSelector(ps[0].UID)
		}
	}
	if l, err := c.Kube.CoreV1().Events(ns).List(ctx, metav1.ListOptions{FieldSelector: fs}); err != nil {
		d.eventsErr = err
	} else {
		d.events = l.Items
	}
	d.egress, d.egressErr = listTyped[v1alpha1.EgressPolicy](ctx, c, egressGVR, ns)
	d.ingress, d.ingressErr = listTyped[v1alpha1.IngressPolicy](ctx, c, ingressGVR, ns)
	return d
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

func (d *nsData) observe(u *unstructured.Unstructured) observed {
	ci := readClaim(u)
	o := observed{claim: ci, sandboxes: d.sandboxes, pods: d.pods[ci.UID],
		events: d.events, eventsErr: d.eventsErr,
		egress: d.egress, egressErr: d.egressErr, ingress: d.ingress, ingressErr: d.ingressErr}
	if t := d.pools[ci.WarmPool]; t != "" {
		o.claim.Template = t
		o.template = d.templates[t]
	}
	return o
}

func listTyped[T any, PT interface {
	*T
	metav1.Object
}](ctx context.Context, c *Clients, gvr schema.GroupVersionResource, ns string) ([]PT, error) {
	l, err := c.Dynamic.Resource(gvr).Namespace(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, shortErr(err)
	}
	out := make([]PT, 0, len(l.Items))
	for i := range l.Items {
		var v T
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(l.Items[i].Object, &v); err != nil {
			return nil, fmt.Errorf("%s %s: %w", gvr.Resource, l.Items[i].GetName(), err)
		}
		out = append(out, PT(&v))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].GetName() < out[j].GetName() })
	return out, nil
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
