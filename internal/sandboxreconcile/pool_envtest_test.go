package sandboxreconcile

import (
	"context"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/sandboxbinding"
)

// TestSandboxPoolAdmission: creating a SandboxPool needs use on its class
// in its namespace (boxe-sandbox-class-use), as a Sandbox does; its
// className cannot change and its replicas are bounded; and only
// boxe-controller may write a claim naming a boxe-rendered warm pool
// (boxe-backend-claim), so a direct claim cannot take a pool's warm VM
// without the use check.
func TestSandboxPoolAdmission(t *testing.T) {
	cfg, admin, kube := startAdmission(t, "../../deploy/charts/boxe/templates/boxe-sandbox-class.yaml")
	ctx := context.Background()
	if _, err := kube.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	g := v1alpha1.GroupVersion.Group
	mustCreate := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// Everyone may create pools and claims in ns; alice may use coding.
	_, err := kube.RbacV1().Roles(ns).Create(ctx, &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "writers"},
		Rules: []rbacv1.PolicyRule{
			{APIGroups: []string{g}, Resources: []string{"sandboxpools"}, Verbs: []string{"create", "update", "get"}},
			{APIGroups: []string{sandboxbinding.ExtensionsGroup}, Resources: []string{"sandboxclaims"}, Verbs: []string{"create", "update", "get"}},
		}}, metav1.CreateOptions{})
	mustCreate(err)
	_, err = kube.RbacV1().RoleBindings(ns).Create(ctx, &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "writers"},
		RoleRef:  rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: "writers"},
		Subjects: []rbacv1.Subject{{APIGroup: "rbac.authorization.k8s.io", Kind: "Group", Name: "system:authenticated"}}}, metav1.CreateOptions{})
	mustCreate(err)
	_, err = kube.RbacV1().Roles(ns).Create(ctx, &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "use-coding"},
		Rules: []rbacv1.PolicyRule{{APIGroups: []string{g}, Resources: []string{"sandboxclasses"}, ResourceNames: []string{"coding"}, Verbs: []string{"use"}}}},
		metav1.CreateOptions{})
	mustCreate(err)
	_, err = kube.RbacV1().RoleBindings(ns).Create(ctx, &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "use-coding"},
		RoleRef:  rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: "use-coding"},
		Subjects: []rbacv1.Subject{{APIGroup: "rbac.authorization.k8s.io", Kind: "User", Name: "alice"}}}, metav1.CreateOptions{})
	mustCreate(err)

	as := func(user string, groups ...string) dynamic.Interface {
		c := rest.CopyConfig(cfg)
		c.Impersonate = rest.ImpersonationConfig{UserName: user, Groups: append(groups, "system:authenticated")}
		return dynamic.NewForConfigOrDie(c)
	}
	poolObj := func(name, class string, replicas int64) *unstructured.Unstructured {
		return u(v1alpha1.GroupVersion.String(), "SandboxPool", name, "", map[string]any{"className": class, "replicas": replicas})
	}
	createPool := func(d dynamic.Interface, o *unstructured.Unstructured, dry bool) (*unstructured.Unstructured, error) {
		opts := metav1.CreateOptions{}
		if dry {
			opts.DryRun = []string{"All"}
		}
		return d.Resource(PoolGVR).Namespace(ns).Create(ctx, o, opts)
	}
	deadline := time.Now().Add(60 * time.Second)
	for {
		_, err := createPool(as("nobody"), poolObj("p", "coding", 1), true)
		if err != nil && strings.Contains(err.Error(), "boxe-sandbox-class-use") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("policy not in effect: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	if _, err := createPool(as("alice"), poolObj("p", "coding", 1), true); err != nil {
		t.Errorf("alice, a pool of her class: %v", err)
	}
	for _, tc := range []struct {
		desc  string
		who   dynamic.Interface
		class string
	}{{"alice, another class", as("alice"), "docker"}, {"bob, no grant", as("bob"), "coding"}} {
		_, err := createPool(tc.who, poolObj("p", tc.class, 1), true)
		if err == nil || !strings.Contains(err.Error(), "ValidatingAdmissionPolicy 'boxe-sandbox-class-use'") ||
			!strings.Contains(err.Error(), "SandboxPool") {
			t.Errorf("%s: %v, want refused by boxe-sandbox-class-use", tc.desc, err)
		}
	}
	// The schema: replicas within 0..32, and className fixed.
	for _, r := range []int64{-1, 33} {
		if _, err := createPool(admin, poolObj("p", "coding", r), true); err == nil {
			t.Errorf("replicas %d accepted", r)
		}
	}
	created, err := createPool(as("alice"), poolObj("p", "coding", 1), false)
	if err != nil {
		t.Fatal(err)
	}
	moved := created.DeepCopy()
	_ = unstructured.SetNestedField(moved.Object, "docker", "spec", "className")
	if _, err := admin.Resource(PoolGVR).Namespace(ns).Update(ctx, moved, metav1.UpdateOptions{}); err == nil ||
		!strings.Contains(err.Error(), "className cannot be changed") {
		t.Errorf("className changed: %v", err)
	}
	scaled := created.DeepCopy()
	_ = unstructured.SetNestedField(scaled.Object, int64(4), "spec", "replicas")
	if _, err := as("alice").Resource(PoolGVR).Namespace(ns).Update(ctx, scaled, metav1.UpdateOptions{}); err != nil {
		t.Errorf("replicas not changeable: %v", err)
	}

	// boxe-backend-claim.
	claimObj := func(name, warmPool, creator string) *unstructured.Unstructured {
		o := u(sandboxbinding.ClaimGVR.GroupVersion().String(), sandboxbinding.KindSandboxClaim, name, "",
			map[string]any{"warmPoolRef": map[string]any{"name": warmPool}})
		o.SetAnnotations(map[string]string{AnnotationCreator: creator})
		return o
	}
	tryClaim := func(d dynamic.Interface, o *unstructured.Unstructured) error {
		_, err := d.Resource(sandboxbinding.ClaimGVR).Namespace(ns).Create(ctx, o, metav1.CreateOptions{DryRun: []string{"All"}})
		return err
	}
	for _, tc := range []struct {
		desc   string
		who    dynamic.Interface
		pool   string
		allows bool
	}{
		{"alice, a boxe-rendered pool", as("alice"), "boxe-0b6f3c2e-1111-2222-3333-444455556666", false},
		{"cluster-admin, a boxe-rendered pool", admin, "boxe-0b6f3c2e-1111-2222-3333-444455556666", false},
		{"boxe-controller, a boxe-rendered pool", as(controllerSA), "boxe-0b6f3c2e-1111-2222-3333-444455556666", true},
		{"alice, a hand-written pool", as("alice"), "team-warm", true},
	} {
		err := tryClaim(tc.who, claimObj("c", tc.pool, "alice"))
		switch {
		case tc.allows && err != nil:
			t.Errorf("%s: refused: %v", tc.desc, err)
		case !tc.allows && (err == nil || !strings.Contains(err.Error(), "ValidatingAdmissionPolicy 'boxe-backend-claim'")):
			t.Errorf("%s: %v, want refused by boxe-backend-claim", tc.desc, err)
		}
	}
	// An update that points a claim at a boxe pool is refused; one that
	// keeps its pool is not checked.
	c, err := as("alice").Resource(sandboxbinding.ClaimGVR).Namespace(ns).Create(ctx, claimObj("c", "team-warm", "alice"), metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	keep := c.DeepCopy()
	keep.SetLabels(map[string]string{"note": "x"})
	if _, err := as("alice").Resource(sandboxbinding.ClaimGVR).Namespace(ns).Update(ctx, keep, metav1.UpdateOptions{DryRun: []string{"All"}}); err != nil {
		t.Errorf("an update keeping the pool: %v", err)
	}
	moveClaim := c.DeepCopy()
	_ = unstructured.SetNestedField(moveClaim.Object, "boxe-0b6f3c2e-1111-2222-3333-444455556666", "spec", "warmPoolRef", "name")
	if _, err := as("alice").Resource(sandboxbinding.ClaimGVR).Namespace(ns).Update(ctx, moveClaim, metav1.UpdateOptions{DryRun: []string{"All"}}); err == nil ||
		!strings.Contains(err.Error(), "boxe-backend-claim") {
		t.Errorf("a claim pointed at a boxe pool: %v, want refused by boxe-backend-claim", err)
	}
}

// TestBackendWarmPoolGuard: only boxe-controller may write a SandboxWarmPool
// naming a SandboxTemplate it rendered (boxe-…), so a warm pool and a claim
// on it, both anyone's to write, cannot run a class's pods without use on
// the class (boxe-backend-warm-pool). Cluster admins are refused too; a
// warm pool naming a hand-written template is not affected, and an update
// that keeps the template is not checked.
func TestBackendWarmPoolGuard(t *testing.T) {
	cfg, admin, kube := startAdmission(t, "../../deploy/charts/boxe/templates/boxe-sandbox-class.yaml")
	ctx := context.Background()
	if _, err := kube.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	// Everyone may write warm pools in ns.
	if _, err := kube.RbacV1().Roles(ns).Create(ctx, &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "warm-pools"},
		Rules: []rbacv1.PolicyRule{{APIGroups: []string{sandboxbinding.ExtensionsGroup}, Resources: []string{"sandboxwarmpools"}, Verbs: []string{"create", "update", "get"}}}},
		metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := kube.RbacV1().RoleBindings(ns).Create(ctx, &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "warm-pools"},
		RoleRef:  rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: "warm-pools"},
		Subjects: []rbacv1.Subject{{APIGroup: "rbac.authorization.k8s.io", Kind: "Group", Name: "system:authenticated"}}}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	as := func(user string, groups ...string) dynamic.Interface {
		c := rest.CopyConfig(cfg)
		c.Impersonate = rest.ImpersonationConfig{UserName: user, Groups: append(groups, "system:authenticated")}
		return dynamic.NewForConfigOrDie(c)
	}
	const (
		agentSandboxSA = "system:serviceaccount:agent-sandbox-system:agent-sandbox-controller"
		rendered       = "boxe-0b6f3c2e-1111-2222-3333-444455556666"
		policy         = "ValidatingAdmissionPolicy 'boxe-backend-warm-pool'"
	)
	warmPool := func(name, template string) *unstructured.Unstructured {
		return u(extV, "SandboxWarmPool", name, "", map[string]any{"replicas": int64(0), "sandboxTemplateRef": map[string]any{"name": template}})
	}
	pools := func(d dynamic.Interface) dynamic.ResourceInterface {
		return d.Resource(sandboxbinding.WarmPoolGVR).Namespace(ns)
	}
	dry := metav1.CreateOptions{DryRun: []string{"All"}}
	deadline := time.Now().Add(60 * time.Second)
	for {
		_, err := pools(as("alice")).Create(ctx, warmPool("steal", rendered), dry)
		if err != nil && strings.Contains(err.Error(), policy) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("policy not in effect: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	for _, tc := range []struct {
		desc   string
		who    dynamic.Interface
		obj    *unstructured.Unstructured
		allows bool
	}{
		{"alice, a pool of hers naming a rendered template", as("alice"), warmPool("steal", rendered), false},
		{"alice, a pool called boxe-… naming a rendered template", as("alice"), warmPool(rendered, rendered), false},
		{"cluster-admin, naming a rendered template", admin, warmPool("steal", rendered), false},
		{"agent-sandbox's controller, naming a rendered template", as(agentSandboxSA, "system:masters"), warmPool("steal", rendered), false},
		{"boxe-controller, naming a rendered template", as(controllerSA, "system:masters"), warmPool(rendered, rendered), true},
		{"alice, naming a hand-written template", as("alice"), warmPool("team-warm", "team-template"), true},
	} {
		_, err := pools(tc.who).Create(ctx, tc.obj, dry)
		switch {
		case tc.allows && err != nil:
			t.Errorf("%s: refused: %v", tc.desc, err)
		case !tc.allows && (err == nil || !strings.Contains(err.Error(), policy) ||
			!strings.Contains(err.Error(), "SandboxTemplate "+rendered+" is rendered by boxe-controller")):
			t.Errorf("%s: %v, want refused by boxe-backend-warm-pool", tc.desc, err)
		}
	}
	// Updates: pointing a pool at a rendered template is refused for anyone
	// but boxe-controller; an update that keeps its template is not checked.
	hand, err := pools(as("alice")).Create(ctx, warmPool("team-warm", "team-template"), metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	move := hand.DeepCopy()
	_ = unstructured.SetNestedField(move.Object, rendered, "spec", "sandboxTemplateRef", "name")
	if _, err := pools(as("alice")).Update(ctx, move, metav1.UpdateOptions{DryRun: []string{"All"}}); err == nil || !strings.Contains(err.Error(), policy) {
		t.Errorf("alice pointed her pool at a rendered template: %v, want refused", err)
	}
	if _, err := pools(as(controllerSA, "system:masters")).Update(ctx, move, metav1.UpdateOptions{DryRun: []string{"All"}}); err != nil {
		t.Errorf("boxe-controller pointed a pool at a rendered template: %v", err)
	}
	owned, err := pools(as(controllerSA, "system:masters")).Create(ctx, warmPool(rendered, rendered), metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	keep := owned.DeepCopy()
	_ = unstructured.SetNestedField(keep.Object, int64(2), "spec", "replicas")
	keep.SetLabels(map[string]string{"note": "x"})
	if _, err := pools(as(agentSandboxSA, "system:masters")).Update(ctx, keep, metav1.UpdateOptions{DryRun: []string{"All"}}); err != nil {
		t.Errorf("an update keeping the rendered template: %v", err)
	}
}
