package egress

import (
	"fmt"
	"strconv"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"

	"github.com/samueltorres/boxe/api/v1alpha1"
)

// The CRD skew guard (docs/architecture.md section 5, decision D25). An API server holding
// an older EgressPolicy CRD prunes fields it does not know, and a pruned
// field whose absence allows more (routes, paths) silently widens a policy.
// The gateway cannot see what was pruned, so it reads the CRD itself and
// decides no policy while the CRD's schema revision is missing, unreadable or
// older than v1alpha1.SchemaRevision. The reverse skew, a newer CRD under
// this gateway, shows as fields this build does not know: such a policy is
// rejected as Invalid (decodePolicy).

var crdGVR = schema.GroupVersionResource{Group: "apiextensions.k8s.io", Version: "v1", Resource: "customresourcedefinitions"}

var policyGVR = v1alpha1.GroupVersion.WithResource("egresspolicies")

// checkSchemaRevision says whether the EgressPolicy CRD, as last watched
// (crd is nil when it does not exist), carries a schema revision this build
// can decide policies under.
func checkSchemaRevision(crd *metav1.ObjectMeta) error {
	if crd == nil {
		return fmt.Errorf("CRD %s not found", v1alpha1.EgressPolicyCRDName)
	}
	raw, ok := crd.Annotations[v1alpha1.SchemaRevisionAnnotation]
	if !ok {
		return fmt.Errorf("CRD %s has no %s annotation", v1alpha1.EgressPolicyCRDName, v1alpha1.SchemaRevisionAnnotation)
	}
	rev, err := strconv.Atoi(raw)
	if err != nil {
		return fmt.Errorf("CRD %s: %s %q is not a number", v1alpha1.EgressPolicyCRDName, v1alpha1.SchemaRevisionAnnotation, raw)
	}
	if rev < v1alpha1.SchemaRevision {
		return fmt.Errorf("CRD %s has schema revision %d, older than this gateway's %d: it may have pruned fields that narrow policies",
			v1alpha1.EgressPolicyCRDName, rev, v1alpha1.SchemaRevision)
	}
	return nil
}

// decodePolicy turns a watched EgressPolicy into the typed object. Fields this
// build does not know (from a newer CRD) are problems that reject the policy
// as Invalid; the fields it does know still name the hosts it keeps denying.
func decodePolicy(u *unstructured.Unstructured) (*v1alpha1.EgressPolicy, []string) {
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
