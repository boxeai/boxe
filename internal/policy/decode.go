package policy

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"

	"github.com/samueltorres/boxe/api/v1alpha1"
)

// Decode turns an EgressPolicy as the API server serves it into the typed
// object, strictly: fields this build does not know are problems, which
// reject the policy as Invalid (CompileInstall's invalid). Since schema revision 7 the API
// server keeps unknown fields, so a misspelled field arrives here rather
// than being pruned. The fields the build does know still name the hosts
// the rejected policy keeps denying, and its selector, which selects as
// written.
//
// It is the one decoder of every component that decides from or reports on
// EgressPolicies: boxe-egress and boxe-controller (internal/egress),
// boxe-node's DNS relay and additive comparison, the console and boxectl.
// A typed client would drop the unknown field silently, and the policy look
// valid, and wider, than the gateway decides.
func Decode(u *unstructured.Unstructured) (*v1alpha1.EgressPolicy, []string) {
	p := &v1alpha1.EgressPolicy{}
	err := runtime.DefaultUnstructuredConverter.FromUnstructuredWithValidation(u.Object, p, true)
	if err == nil {
		return p, nil
	}
	problems := []string{"fields this gateway does not know: " + err.Error()}
	p = &v1alpha1.EgressPolicy{}
	if err2 := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, p); err2 != nil {
		// Not even the known fields decode: keep only the name, which
		// rejects the policy (it has no rules).
		p = &v1alpha1.EgressPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: u.GetNamespace(), Name: u.GetName()}}
		problems = append(problems, "undecodable: "+err2.Error())
	}
	return p, problems
}

// DecodeAll decodes each object with Decode: the policies, and the
// problems of each Invalid one, keyed as CompileInstall's invalid.
func DecodeAll(objs []*unstructured.Unstructured) ([]*v1alpha1.EgressPolicy, map[PolicyRef][]string) {
	out := make([]*v1alpha1.EgressPolicy, 0, len(objs))
	invalid := map[PolicyRef][]string{}
	for _, u := range objs {
		p, problems := Decode(u)
		if len(problems) > 0 {
			invalid[PolicyRef{Namespace: p.Namespace, Name: p.Name}] = problems
		}
		out = append(out, p)
	}
	return out, invalid
}
