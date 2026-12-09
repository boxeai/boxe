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
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/sandboxbinding"
)

// TestSandboxPoolAdmission: creating a SandboxPool needs use on its class
// in its namespace (boxe-sandbox-class-use), as a Sandbox does; its
// className cannot change and its replicas are bounded.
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

}

// TestBackendWriterGuard: there is one front door (boxe-backend-writer).
// Only boxe-controller creates SandboxTemplates, SandboxWarmPools and
// SandboxClaims, and only agent-sandbox's controller agent-sandbox
// Sandboxes; either controller updates the extension objects, only
// agent-sandbox's its Sandboxes. Anyone else is refused, cluster admins
// included (here every user is in system:masters, so RBAC is never what
// refuses), unless the update changes no spec, label or annotation and
// adds no owner reference: the garbage collector's and a finalizer's.
func TestBackendWriterGuard(t *testing.T) {
	cfg, admin, kube := startAdmission(t, "../../deploy/charts/boxe/templates/boxe-sandbox-class.yaml")
	ctx := context.Background()
	if _, err := kube.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	as := func(user string) dynamic.Interface {
		c := rest.CopyConfig(cfg)
		c.Impersonate = rest.ImpersonationConfig{UserName: user, Groups: []string{"system:masters", "system:authenticated"}}
		return dynamic.NewForConfigOrDie(c)
	}
	const (
		agentSandboxSA = "system:serviceaccount:agent-sandbox-system:agent-sandbox-controller"
		policy         = "ValidatingAdmissionPolicy 'boxe-backend-writer'"
	)
	podTmpl := map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"name": "main", "image": "x"}}}}
	objs := map[string]func(name string) *unstructured.Unstructured{
		"SandboxTemplate": func(n string) *unstructured.Unstructured {
			return u(extV, "SandboxTemplate", n, "", map[string]any{"podTemplate": podTmpl})
		},
		"SandboxWarmPool": func(n string) *unstructured.Unstructured {
			return u(extV, "SandboxWarmPool", n, "", map[string]any{"replicas": int64(0), "sandboxTemplateRef": map[string]any{"name": n}})
		},
		"SandboxClaim": func(n string) *unstructured.Unstructured {
			return u(extV, "SandboxClaim", n, "", map[string]any{"warmPoolRef": map[string]any{"name": n}})
		},
		"Sandbox": func(n string) *unstructured.Unstructured {
			return u(sandboxbinding.SandboxGVR.GroupVersion().String(), "Sandbox", n, "", map[string]any{"podTemplate": podTmpl})
		},
	}
	gvrs := map[string]schema.GroupVersionResource{"SandboxTemplate": sandboxbinding.TemplateGVR, "SandboxWarmPool": sandboxbinding.WarmPoolGVR,
		"SandboxClaim": sandboxbinding.ClaimGVR, "Sandbox": sandboxbinding.SandboxGVR}
	res := func(d dynamic.Interface, kind string) dynamic.ResourceInterface {
		return d.Resource(gvrs[kind]).Namespace(ns)
	}
	refused := func(err error) bool {
		return err != nil && strings.Contains(err.Error(), policy) &&
			strings.Contains(err.Error(), "create a Sandbox or a SandboxPool of a SandboxClass instead")
	}
	dry := metav1.CreateOptions{DryRun: []string{"All"}}
	deadline := time.Now().Add(60 * time.Second)
	for {
		_, err := res(as("alice"), "SandboxClaim").Create(ctx, objs["SandboxClaim"]("probe"), dry)
		if refused(err) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("policy not in effect: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}

	// Creates.
	writer := map[string]string{"SandboxTemplate": controllerSA, "SandboxWarmPool": controllerSA, "SandboxClaim": controllerSA, "Sandbox": agentSandboxSA}
	for kind, mk := range objs {
		for _, who := range []struct {
			name string
			d    dynamic.Interface
		}{
			{"alice", as("alice")}, {"a cluster admin", admin}, {"a namespace's service account", as("system:serviceaccount:" + ns + ":default")},
			{"boxe-controller of another namespace", as("system:serviceaccount:other:boxe-controller")},
			{controllerSA, as(controllerSA)}, {agentSandboxSA, as(agentSandboxSA)},
		} {
			_, err := res(who.d, kind).Create(ctx, mk("c"), dry)
			switch {
			case who.name == writer[kind] && err != nil:
				t.Errorf("%s creating a %s: refused: %v", who.name, kind, err)
			case who.name != writer[kind] && !refused(err):
				t.Errorf("%s creating a %s: %v, want refused by boxe-backend-writer", who.name, kind, err)
			}
		}
	}

	// Updates, on objects their writers made.
	upd := metav1.UpdateOptions{DryRun: []string{"All"}}
	owner := []any{map[string]any{"apiVersion": "boxe.boxeai.github.io/v1alpha1", "kind": "Sandbox", "name": "x", "uid": "boxe-uid", "controller": true}}
	for kind, mk := range objs {
		o := mk("u")
		o.SetOwnerReferences(nil)
		_ = unstructured.SetNestedSlice(o.Object, owner, "metadata", "ownerReferences")
		created, err := res(as(writer[kind]), kind).Create(ctx, o, metav1.CreateOptions{})
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		changes := map[string]func(o *unstructured.Unstructured){
			"its spec": func(o *unstructured.Unstructured) {
				switch kind {
				case "SandboxClaim":
					_ = unstructured.SetNestedField(o.Object, "other", "spec", "warmPoolRef", "name")
				case "SandboxWarmPool":
					_ = unstructured.SetNestedField(o.Object, int64(3), "spec", "replicas")
				default:
					_ = unstructured.SetNestedSlice(o.Object, []any{map[string]any{"name": "main", "image": "y"}}, "spec", "podTemplate", "spec", "containers")
				}
			},
			"a label":       func(o *unstructured.Unstructured) { o.SetLabels(map[string]string{"boxe.dev/class": "agent"}) },
			"an annotation": func(o *unstructured.Unstructured) { o.SetAnnotations(map[string]string{"boxe.dev/creator": "bob"}) },
			"an owner": func(o *unstructured.Unstructured) {
				_ = unstructured.SetNestedSlice(o.Object, append([]any{map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "name": "y", "uid": "cm-uid"}}, owner...), "metadata", "ownerReferences")
			},
			"an owner controller flag": func(o *unstructured.Unstructured) {
				_ = unstructured.SetNestedSlice(o.Object, []any{map[string]any{"apiVersion": "boxe.boxeai.github.io/v1alpha1", "kind": "Sandbox", "name": "x", "uid": "boxe-uid", "controller": false}}, "metadata", "ownerReferences")
			},
			"an owner blockOwnerDeletion flag": func(o *unstructured.Unstructured) {
				_ = unstructured.SetNestedSlice(o.Object, []any{map[string]any{"apiVersion": "boxe.boxeai.github.io/v1alpha1", "kind": "Sandbox", "name": "x", "uid": "boxe-uid", "controller": true, "blockOwnerDeletion": true}}, "metadata", "ownerReferences")
			},
		}
		bookkeeping := map[string]func(o *unstructured.Unstructured){
			"adds a finalizer":         func(o *unstructured.Unstructured) { o.SetFinalizers([]string{"example.com/hold"}) },
			"removes its owner":        func(o *unstructured.Unstructured) { o.SetOwnerReferences(nil) },
			"changes nothing it names": func(o *unstructured.Unstructured) {},
		}
		for what, change := range changes {
			c := created.DeepCopy()
			change(c)
			for _, who := range []struct {
				name string
				d    dynamic.Interface
			}{{"alice", as("alice")}, {"a cluster admin", admin}, {controllerSA, as(controllerSA)}, {agentSandboxSA, as(agentSandboxSA)}} {
				allowed := who.name == agentSandboxSA || (who.name == controllerSA && kind != "Sandbox")
				_, err := res(who.d, kind).Update(ctx, c, upd)
				switch {
				case allowed && err != nil:
					t.Errorf("%s changing %s of a %s: refused: %v", who.name, what, kind, err)
				case !allowed && !refused(err):
					t.Errorf("%s changing %s of a %s: %v, want refused by boxe-backend-writer", who.name, what, kind, err)
				}
			}
		}
		for what, change := range bookkeeping {
			c := created.DeepCopy()
			change(c)
			if _, err := res(as("alice"), kind).Update(ctx, c, upd); err != nil {
				t.Errorf("alice's update that %s on a %s: refused: %v", what, kind, err)
			}
		}
		if kind == "SandboxWarmPool" {
			scale, err := res(admin, kind).Get(ctx, created.GetName(), metav1.GetOptions{}, "scale")
			if err != nil {
				t.Fatalf("get SandboxWarmPool/scale: %v", err)
			}
			_ = unstructured.SetNestedField(scale.Object, int64(3), "spec", "replicas")
			for _, who := range []struct {
				name string
				d    dynamic.Interface
			}{{"alice", as("alice")}, {"a cluster admin", admin}, {controllerSA, as(controllerSA)}, {agentSandboxSA, as(agentSandboxSA)}} {
				allowed := who.name == agentSandboxSA || who.name == controllerSA
				_, err := res(who.d, kind).Update(ctx, scale.DeepCopy(), upd, "scale")
				switch {
				case allowed && err != nil:
					t.Errorf("%s scaling a SandboxWarmPool: refused: %v", who.name, err)
				case !allowed && !refused(err):
					t.Errorf("%s scaling a SandboxWarmPool: %v, want refused by boxe-backend-writer", who.name, err)
				}
			}
		}
	}
}
