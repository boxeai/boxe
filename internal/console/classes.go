package console

import (
	"errors"
	"net/http"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/sandboxcli"
)

// listClasses is GET /api/classes?namespace=: the SandboxClasses the user
// may use in the namespace (D113), as boxectl sandbox classes lists them,
// with the user's own credentials. Classes are admin-only (D112): the
// console has no endpoint that writes one.
func (a *API) listClasses(w http.ResponseWriter, r *http.Request) {
	ns := a.namespaceParam(r)
	if ns == "" {
		// DECISION(P8.4): which classes one may use is a per-namespace
		// answer (the use grant is checked in the namespace), so the
		// endpoint needs one; the page asks per Team.
		writeError(w, http.StatusUnprocessableEntity, "Invalid", "choose a team: which SandboxClasses you may use depends on the namespace", "namespace")
		return
	}
	out, err := a.Clients.ListClasses(r.Context(), ns)
	if err != nil {
		writeKubeError(w, err, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// classReasons are the D122 reasons a refused create names, in the order
// the precheck can return them.
// precheckRefusal turns sandboxcli's precheck refusal (an APIError that
// wraps no API server error) into a 422 with its D122 reason and the
// field it is about, so the page can show it beside that field.
//
// The reason and field are sandboxcli's own (APIError.Reason, Field).
func precheckRefusal(err error) (reason, field string, ok bool) {
	var ae *sandboxcli.APIError
	if !errors.As(err, &ae) || ae.Reason == "" {
		return "", "", false
	}
	return ae.Reason, ae.Field, true
}

// ownedByBoxeSandbox is whether a boxe Sandbox controls the object: the
// template and the empty warm pool boxe-controller renders per class-made
// Sandbox (D120).
func ownedByBoxeSandbox(u *unstructured.Unstructured) bool {
	return sandboxcli.OwnedByBoxe(u.GetOwnerReferences())
}

// templatePorts are the TCP ports a SandboxTemplate's containers declare.
func templatePorts(t *unstructured.Unstructured) []int32 {
	m, ok, _ := unstructured.NestedMap(t.Object, "spec", "podTemplate", "spec")
	if !ok {
		return nil
	}
	var spec corev1.PodSpec
	if runtime.DefaultUnstructuredConverter.FromUnstructured(m, &spec) != nil {
		return nil
	}
	var out []int32
	for _, c := range spec.Containers {
		for _, p := range c.Ports {
			if p.Protocol == "" || p.Protocol == corev1.ProtocolTCP {
				out = append(out, p.ContainerPort)
			}
		}
	}
	return out
}

// sandboxPorts is what a boxe Sandbox's pod carries: labels and ports.
type sandboxPorts struct {
	labels map[string]string
	ports  []int32
}

// boxeSandboxPorts is, for each boxe Sandbox in ns, the labels its pod
// carries (its class's, read with the user's credentials) and the ports it
// declares, which are its own (Q216). A Sandbox whose class cannot be read
// is left out.
func (a *API) boxeSandboxPorts(r *http.Request, ns string) []sandboxPorts {
	l, err := a.Clients.Dynamic.Resource(sandboxcli.ClassGVR).List(r.Context(), metav1.ListOptions{})
	if err != nil {
		return nil
	}
	labels := map[string]map[string]string{}
	for i := range l.Items {
		var cl v1alpha1.SandboxClass
		if runtime.DefaultUnstructuredConverter.FromUnstructured(l.Items[i].Object, &cl) != nil {
			continue
		}
		labels[cl.Name] = sandboxcli.SummarizeClass(&cl).Labels
	}
	var out []sandboxPorts
	for _, sb := range a.Cache.Boxes(ns) {
		ls, ok := labels[sb.Spec.ClassName]
		if !ok {
			continue
		}
		sp := sandboxPorts{labels: ls}
		for _, p := range sb.Spec.Ports {
			sp.ports = append(sp.ports, int32(p))
		}
		out = append(out, sp)
	}
	return out
}
