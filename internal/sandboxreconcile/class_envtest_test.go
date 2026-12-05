package sandboxreconcile

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/sandboxbinding"
	"github.com/samueltorres/boxe/internal/sandboxcli"
)

// startAdmission starts a kube-apiserver (envtest, 1.37) with boxe's and
// agent-sandbox's CRDs and the admission policies in files.
func startAdmission(t *testing.T, files ...string) (*rest.Config, dynamic.Interface, *kubernetes.Clientset) {
	t.Helper()
	if testing.Short() {
		t.Skip("starts a kube-apiserver")
	}
	dir := t.TempDir()
	b, err := os.ReadFile("../../deploy/agent-sandbox/sandbox-with-extensions.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var crds [][]byte
	for _, u := range decodeAll(t, b) {
		if u.GetKind() == "CustomResourceDefinition" {
			y, _ := yaml.Marshal(u.Object)
			crds = append(crds, y)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "agent-sandbox.yaml"), bytes.Join(crds, []byte("\n---\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	env := &envtest.Environment{CRDDirectoryPaths: []string{"../../deploy/charts/boxe/crds", dir}, ErrorIfCRDPathMissing: true}
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		d, err := envtest.SetupEnvtestDefaultBinaryAssetsDirectory()
		if err != nil {
			t.Fatal(err)
		}
		env.BinaryAssetsDirectory, env.DownloadBinaryAssets, env.DownloadBinaryAssetsVersion = d, true, "v1.37.0"
	}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("starting envtest: %v", err)
	}
	t.Cleanup(func() { _ = env.Stop() })
	admin := dynamic.NewForConfigOrDie(cfg)
	kube := kubernetes.NewForConfigOrDie(cfg)
	ctx := context.Background()
	for _, f := range files {
		pb, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range decodeAll(t, pb) {
			gvr := map[string]schema.GroupVersionResource{
				"ValidatingAdmissionPolicy":        {Group: "admissionregistration.k8s.io", Version: "v1", Resource: "validatingadmissionpolicies"},
				"ValidatingAdmissionPolicyBinding": {Group: "admissionregistration.k8s.io", Version: "v1", Resource: "validatingadmissionpolicybindings"},
				"MutatingAdmissionPolicy":          {Group: "admissionregistration.k8s.io", Version: "v1", Resource: "mutatingadmissionpolicies"},
				"MutatingAdmissionPolicyBinding":   {Group: "admissionregistration.k8s.io", Version: "v1", Resource: "mutatingadmissionpolicybindings"},
				"ClusterRole":                      {Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "clusterroles"},
				"ClusterRoleBinding":               {Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "clusterrolebindings"},
			}[u.GetKind()]
			if gvr.Resource == "" {
				t.Fatalf("%s: unexpected %s", f, u.GetKind())
			}
			if _, err := admin.Resource(gvr).Create(ctx, u, metav1.CreateOptions{}); err != nil {
				t.Fatalf("%s %s: %v", u.GetKind(), u.GetName(), err)
			}
		}
	}
	return cfg, admin, kube
}

// TestSandboxClassUse is D113's proof: the CEL authorizer check
// authorizer.group(...).resource('sandboxclasses').namespace(n).name(x).check('use')
// is satisfied by a namespaced RoleBinding (to a user or a group) granting
// use on x in n, and by a ClusterRoleBinding in every namespace; without a
// grant, or with one for another class or namespace, the Sandbox is refused.
// The users are not system:masters: RBAC decides.
func TestSandboxClassUse(t *testing.T) {
	cfg, admin, kube := startAdmission(t, "../../deploy/charts/boxe/templates/boxe-sandbox-class.yaml")
	ctx := context.Background()
	for _, n := range []string{ns, "other"} {
		if _, err := kube.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: n}}, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	rule := func(verbs []string, res string, names ...string) rbacv1.PolicyRule {
		return rbacv1.PolicyRule{APIGroups: []string{v1alpha1.GroupVersion.Group}, Resources: []string{res}, ResourceNames: names, Verbs: verbs}
	}
	mustCreate := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// Everyone may create boxe Sandboxes everywhere: only use differs.
	_, err := kube.RbacV1().ClusterRoles().Create(ctx, &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "sandboxes"},
		Rules: []rbacv1.PolicyRule{rule([]string{"create"}, "sandboxes")}}, metav1.CreateOptions{})
	mustCreate(err)
	_, err = kube.RbacV1().ClusterRoleBindings().Create(ctx, &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "sandboxes"},
		RoleRef:  rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: "sandboxes"},
		Subjects: []rbacv1.Subject{{APIGroup: "rbac.authorization.k8s.io", Kind: "Group", Name: "system:authenticated"}}}, metav1.CreateOptions{})
	mustCreate(err)
	// alice: use agent in ns, by a namespaced RoleBinding to her.
	// team-research: use coding in ns, by a RoleBinding to the group.
	// bob: use docker everywhere, by a ClusterRoleBinding.
	_, err = kube.RbacV1().Roles(ns).Create(ctx, &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: "use-agent"},
		Rules: []rbacv1.PolicyRule{rule([]string{"use"}, "sandboxclasses", "agent")}}, metav1.CreateOptions{})
	mustCreate(err)
	_, err = kube.RbacV1().RoleBindings(ns).Create(ctx, &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "use-agent"},
		RoleRef:  rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: "use-agent"},
		Subjects: []rbacv1.Subject{{APIGroup: "rbac.authorization.k8s.io", Kind: "User", Name: "alice"}}}, metav1.CreateOptions{})
	mustCreate(err)
	_, err = kube.RbacV1().ClusterRoles().Create(ctx, &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "use-coding"},
		Rules: []rbacv1.PolicyRule{rule([]string{"use"}, "sandboxclasses", "coding")}}, metav1.CreateOptions{})
	mustCreate(err)
	_, err = kube.RbacV1().RoleBindings(ns).Create(ctx, &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "use-coding"},
		RoleRef:  rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: "use-coding"},
		Subjects: []rbacv1.Subject{{APIGroup: "rbac.authorization.k8s.io", Kind: "Group", Name: "team-research"}}}, metav1.CreateOptions{})
	mustCreate(err)
	_, err = kube.RbacV1().ClusterRoles().Create(ctx, &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "use-docker"},
		Rules: []rbacv1.PolicyRule{rule([]string{"use"}, "sandboxclasses", "docker")}}, metav1.CreateOptions{})
	mustCreate(err)
	_, err = kube.RbacV1().ClusterRoleBindings().Create(ctx, &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "use-docker"},
		RoleRef:  rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: "use-docker"},
		Subjects: []rbacv1.Subject{{APIGroup: "rbac.authorization.k8s.io", Kind: "User", Name: "bob"}}}, metav1.CreateOptions{})
	mustCreate(err)
	// A use grant without a name grants every class: shown, not shipped.
	_, err = kube.RbacV1().ClusterRoles().Create(ctx, &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: "use-any"},
		Rules: []rbacv1.PolicyRule{rule([]string{"use"}, "sandboxclasses")}}, metav1.CreateOptions{})
	mustCreate(err)
	_, err = kube.RbacV1().RoleBindings("other").Create(ctx, &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "use-any"},
		RoleRef:  rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: "use-any"},
		Subjects: []rbacv1.Subject{{APIGroup: "rbac.authorization.k8s.io", Kind: "User", Name: "dave"}}}, metav1.CreateOptions{})
	mustCreate(err)

	as := func(user string, groups ...string) dynamic.Interface {
		c := rest.CopyConfig(cfg)
		c.Impersonate = rest.ImpersonationConfig{UserName: user, Groups: append(groups, "system:authenticated")}
		return dynamic.NewForConfigOrDie(c)
	}
	create := func(d dynamic.Interface, n, class string) error {
		o := u(v1alpha1.GroupVersion.String(), "Sandbox", "s", "", map[string]any{"className": class})
		o.SetNamespace(n)
		_, err := d.Resource(sandboxcli.BoxeSandboxGVR).Namespace(n).Create(ctx, o, metav1.CreateOptions{DryRun: []string{"All"}})
		return err
	}
	// The policy takes effect a moment after it is created.
	deadline := time.Now().Add(60 * time.Second)
	for {
		err := create(as("nobody"), ns, "agent")
		if err != nil && strings.Contains(err.Error(), "boxe-sandbox-class-use") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("policy not in effect: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	_ = admin
	for _, tc := range []struct {
		who    dynamic.Interface
		desc   string
		n      string
		class  string
		allows bool
	}{
		{as("alice"), "alice, namespaced RoleBinding, her class", ns, "agent", true},
		{as("alice"), "alice, another class", ns, "docker", false},
		{as("alice"), "alice, her class in another namespace", "other", "agent", false},
		{as("carol", "team-research"), "a group's RoleBinding", ns, "coding", true},
		{as("carol"), "carol without the group", ns, "coding", false},
		{as("carol", "team-research"), "the group in another namespace", "other", "coding", false},
		{as("bob"), "bob, ClusterRoleBinding", ns, "docker", true},
		{as("bob"), "bob, ClusterRoleBinding, another namespace", "other", "docker", true},
		{as("bob"), "bob, a class he has no grant for", ns, "agent", false},
		{as("dave"), "a use grant with no resource name, in its namespace", "other", "anything", true},
		{as("dave"), "that grant outside its namespace", ns, "anything", false},
		{as("nobody"), "no grant at all", ns, "agent", false},
		{dynamic.NewForConfigOrDie(cfg), "system:masters", ns, "agent", true},
	} {
		err := create(tc.who, tc.n, tc.class)
		switch {
		case tc.allows && err != nil:
			t.Errorf("%s: refused: %v", tc.desc, err)
		case !tc.allows && (err == nil || !strings.Contains(err.Error(), "ValidatingAdmissionPolicy 'boxe-sandbox-class-use'") ||
			!strings.Contains(err.Error(), fmt.Sprintf("you may not use SandboxClass %s in namespace %s", tc.class, tc.n))):
			t.Errorf("%s: %v, want refused by boxe-sandbox-class-use", tc.desc, err)
		}
	}
}

// TestClassLabelGuard (D117): only boxe-controller puts boxe.dev/class in a
// SandboxTemplate, and only agent-sandbox's controller in an agent-sandbox
// Sandbox's pod template or a pod. An update that keeps it is not checked.
func TestClassLabelGuard(t *testing.T) {
	cfg, admin, kube := startAdmission(t, "../../deploy/charts/boxe/templates/boxe-sandbox-class.yaml")
	ctx := context.Background()
	if _, err := kube.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	as := func(user string, groups ...string) dynamic.Interface {
		c := rest.CopyConfig(cfg)
		c.Impersonate = rest.ImpersonationConfig{UserName: user, Groups: append(groups, "system:masters", "system:authenticated")}
		return dynamic.NewForConfigOrDie(c)
	}
	const agentSandboxSA = "system:serviceaccount:agent-sandbox-system:agent-sandbox-controller"
	podTmpl := func(class string) map[string]any {
		md := map[string]any{"labels": map[string]any{"boxe.dev/profile": "x"}}
		if class != "" {
			md["labels"].(map[string]any)["boxe.dev/class"] = class
		}
		return map[string]any{"metadata": md, "spec": map[string]any{"containers": []any{map[string]any{"name": "main", "image": "x"}}}}
	}
	tmpl := func(class string) *unstructured.Unstructured {
		o := u("extensions.agents.x-k8s.io/v1beta1", "SandboxTemplate", "t", "", map[string]any{"podTemplate": podTmpl(class)})
		return o
	}
	asbx := func(class string) *unstructured.Unstructured {
		return u("agents.x-k8s.io/v1beta1", "Sandbox", "s", "", map[string]any{"podTemplate": podTmpl(class)})
	}
	pod := func(class string) *unstructured.Unstructured {
		o := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "v1", "kind": "Pod",
			"metadata": map[string]any{"name": "p", "namespace": ns}, "spec": podTmpl("")["spec"]}}
		if class != "" {
			o.SetLabels(map[string]string{"boxe.dev/class": class})
		}
		return o
	}
	gvrs := map[string]schema.GroupVersionResource{"SandboxTemplate": sandboxbinding.TemplateGVR, "Sandbox": sandboxbinding.SandboxGVR,
		"Pod": {Version: "v1", Resource: "pods"}}
	dry := metav1.CreateOptions{DryRun: []string{"All"}}
	try := func(d dynamic.Interface, o *unstructured.Unstructured) error {
		_, err := d.Resource(gvrs[o.GetKind()]).Namespace(ns).Create(ctx, o, dry)
		return err
	}
	deadline := time.Now().Add(60 * time.Second)
	for {
		err := try(as("alice"), tmpl("agent"))
		if err != nil && strings.Contains(err.Error(), "boxe-class-label") {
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
		{"a template by boxe-controller", as(controllerSA), tmpl("agent"), true},
		{"a template by alice", as("alice"), tmpl("agent"), false},
		{"a template by agent-sandbox", as(agentSandboxSA), tmpl("agent"), false},
		{"a template without the label", as("alice"), tmpl(""), true},
		{"a direct Sandbox by alice", as("alice"), asbx("agent"), false},
		{"a Sandbox by agent-sandbox", as(agentSandboxSA), asbx("agent"), true},
		{"a Sandbox by boxe-controller", as(controllerSA), asbx("agent"), false},
		{"a pod by alice", as("alice"), pod("agent"), false},
		{"a pod by agent-sandbox", as(agentSandboxSA), pod("agent"), true},
		{"a pod without it", as("alice"), pod(""), true},
	} {
		err := try(tc.who, tc.obj)
		switch {
		case tc.allows && err != nil:
			t.Errorf("%s: refused: %v", tc.desc, err)
		case !tc.allows && (err == nil || !strings.Contains(err.Error(), "ValidatingAdmissionPolicy 'boxe-class-label'")):
			t.Errorf("%s: %v, want refused by boxe-class-label", tc.desc, err)
		}
	}
	// Updates: keeping the label passes for anyone; adding or changing it
	// does not.
	created, err := as(controllerSA).Resource(sandboxbinding.TemplateGVR).Namespace(ns).Create(ctx, tmpl("agent"), metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	keep := created.DeepCopy()
	keep.SetAnnotations(map[string]string{"note": "x"})
	if _, err := admin.Resource(sandboxbinding.TemplateGVR).Namespace(ns).Update(ctx, keep, metav1.UpdateOptions{DryRun: []string{"All"}}); err != nil {
		t.Errorf("an update keeping the label: %v", err)
	}
	change := created.DeepCopy()
	_ = unstructured.SetNestedField(change.Object, "docker", "spec", "podTemplate", "metadata", "labels", "boxe.dev/class")
	if _, err := as("alice").Resource(sandboxbinding.TemplateGVR).Namespace(ns).Update(ctx, change, metav1.UpdateOptions{}); err == nil ||
		!strings.Contains(err.Error(), "boxe-class-label") {
		t.Errorf("alice changed the class label: %v", err)
	}
	plain, err := as("alice").Resource(sandboxbinding.TemplateGVR).Namespace(ns).Create(ctx, func() *unstructured.Unstructured { o := tmpl(""); o.SetName("plain"); return o }(), metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	_ = unstructured.SetNestedField(plain.Object, "agent", "spec", "podTemplate", "metadata", "labels", "boxe.dev/class")
	if _, err := as("alice").Resource(sandboxbinding.TemplateGVR).Namespace(ns).Update(ctx, plain, metav1.UpdateOptions{}); err == nil ||
		!strings.Contains(err.Error(), "boxe-class-label") {
		t.Errorf("alice added the class label: %v", err)
	}
}

// TestSandboxLabelGuard: nobody puts boxe.dev/sandbox on a SandboxTemplate,
// an agent-sandbox Sandbox's pod template or a pod, not even boxe-controller
// or agent-sandbox's controller; the binding derives it. An update that
// keeps it is not checked.
func TestSandboxLabelGuard(t *testing.T) {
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
	const agentSandboxSA = "system:serviceaccount:agent-sandbox-system:agent-sandbox-controller"
	labels := func(sandbox string) map[string]any {
		l := map[string]any{"boxe.dev/profile": "x"}
		if sandbox != "" {
			l["boxe.dev/sandbox"] = sandbox
		}
		return l
	}
	podTmpl := func(sandbox string) map[string]any {
		return map[string]any{"metadata": map[string]any{"labels": labels(sandbox)},
			"spec": map[string]any{"containers": []any{map[string]any{"name": "main", "image": "x"}}}}
	}
	tmpl := func(sandbox string) *unstructured.Unstructured {
		return u("extensions.agents.x-k8s.io/v1beta1", "SandboxTemplate", "t", "", map[string]any{"podTemplate": podTmpl(sandbox)})
	}
	asbx := func(sandbox string) *unstructured.Unstructured {
		return u("agents.x-k8s.io/v1beta1", "Sandbox", "s", "", map[string]any{"podTemplate": podTmpl(sandbox)})
	}
	pod := func(sandbox string) *unstructured.Unstructured {
		return &unstructured.Unstructured{Object: map[string]any{"apiVersion": "v1", "kind": "Pod",
			"metadata": map[string]any{"name": "p", "namespace": ns, "labels": labels(sandbox)}, "spec": podTmpl("")["spec"]}}
	}
	gvrs := map[string]schema.GroupVersionResource{"SandboxTemplate": sandboxbinding.TemplateGVR, "Sandbox": sandboxbinding.SandboxGVR,
		"Pod": {Version: "v1", Resource: "pods"}}
	dry := metav1.CreateOptions{DryRun: []string{"All"}}
	try := func(d dynamic.Interface, o *unstructured.Unstructured) error {
		_, err := d.Resource(gvrs[o.GetKind()]).Namespace(ns).Create(ctx, o, dry)
		return err
	}
	const policy = "ValidatingAdmissionPolicy 'boxe-sandbox-label'"
	deadline := time.Now().Add(60 * time.Second)
	for {
		err := try(as("alice"), tmpl("victim"))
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
		{"a template by boxe-controller", as(controllerSA), tmpl("victim"), false},
		{"a template by alice", as("alice"), tmpl("victim"), false},
		{"a template without it", as("alice"), tmpl(""), true},
		{"a Sandbox by agent-sandbox", as(agentSandboxSA), asbx("victim"), false},
		{"a Sandbox by alice", as("alice"), asbx("victim"), false},
		{"a Sandbox without it", as("alice"), asbx(""), true},
		{"a pod by agent-sandbox", as(agentSandboxSA), pod("victim"), false},
		{"a pod by alice", as("alice"), pod("victim"), false},
		{"a pod without it", as("alice"), pod(""), true},
	} {
		err := try(tc.who, tc.obj)
		switch {
		case tc.allows && err != nil:
			t.Errorf("%s: refused: %v", tc.desc, err)
		case !tc.allows && (err == nil || !strings.Contains(err.Error(), policy)):
			t.Errorf("%s: %v, want refused by boxe-sandbox-label", tc.desc, err)
		}
	}
	// An empty value is still the key.
	empty := pod("")
	_ = unstructured.SetNestedField(empty.Object, "", "metadata", "labels", "boxe.dev/sandbox")
	if err := try(as("alice"), empty); err == nil || !strings.Contains(err.Error(), policy) {
		t.Errorf("a pod with boxe.dev/sandbox empty: %v, want refused", err)
	}

	// Updates: adding or changing it is refused; keeping one that predates
	// the policy is not (here an object made before the binding existed is
	// stood in for by deleting and re-creating the binding).
	plain, err := as("alice").Resource(sandboxbinding.TemplateGVR).Namespace(ns).Create(ctx, tmpl(""), metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	add := plain.DeepCopy()
	_ = unstructured.SetNestedField(add.Object, "victim", "spec", "podTemplate", "metadata", "labels", "boxe.dev/sandbox")
	if _, err := as(controllerSA).Resource(sandboxbinding.TemplateGVR).Namespace(ns).Update(ctx, add, metav1.UpdateOptions{}); err == nil ||
		!strings.Contains(err.Error(), policy) {
		t.Errorf("boxe-controller added the label: %v", err)
	}
	vapb := admin.Resource(schema.GroupVersionResource{Group: "admissionregistration.k8s.io", Version: "v1", Resource: "validatingadmissionpolicybindings"})
	binding, err := vapb.Get(ctx, "boxe-sandbox-label", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := vapb.Delete(ctx, "boxe-sandbox-label", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	var old *unstructured.Unstructured
	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		o := tmpl("victim")
		o.SetName("old")
		if old, err = as("alice").Resource(sandboxbinding.TemplateGVR).Namespace(ns).Create(ctx, o, metav1.CreateOptions{}); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("policy still in effect after its binding was deleted: %v", err)
		}
	}
	binding.SetResourceVersion("")
	if _, err := vapb.Create(ctx, binding, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	change := old.DeepCopy()
	_ = unstructured.SetNestedField(change.Object, "other", "spec", "podTemplate", "metadata", "labels", "boxe.dev/sandbox")
	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		_, err := as("alice").Resource(sandboxbinding.TemplateGVR).Namespace(ns).Update(ctx, change, metav1.UpdateOptions{DryRun: []string{"All"}})
		if err != nil && strings.Contains(err.Error(), policy) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("changing the label: %v, want refused", err)
		}
	}
	keep := old.DeepCopy()
	keep.SetAnnotations(map[string]string{"note": "x"})
	if _, err := as("alice").Resource(sandboxbinding.TemplateGVR).Namespace(ns).Update(ctx, keep, metav1.UpdateOptions{DryRun: []string{"All"}}); err != nil {
		t.Errorf("an update keeping the label: %v", err)
	}
}

// TestClaimLabelGuard: agent-sandbox's controller copies a SandboxClaim's
// spec.additionalPodMetadata.labels onto the claimed Sandbox and its pod, so
// nobody may put boxe.dev/class (boxe-class-label) or boxe.dev/sandbox
// (boxe-sandbox-label) there: not a user, not a cluster admin, not
// boxe-controller or agent-sandbox's controller. Otherwise a claim on a warm
// pool of an unlabelled template would run a pod in a class its author may
// not use. A claim without them, and boxe-controller's own claim, pass; an
// update adding one is refused.
func TestClaimLabelGuard(t *testing.T) {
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
	const agentSandboxSA = "system:serviceaccount:agent-sandbox-system:agent-sandbox-controller"
	claims := func(d dynamic.Interface) dynamic.ResourceInterface {
		return d.Resource(sandboxbinding.ClaimGVR).Namespace(ns)
	}
	claim := func(name string, labels map[string]any) *unstructured.Unstructured {
		spec := map[string]any{"warmPoolRef": map[string]any{"name": "plain"}}
		if labels != nil {
			spec["additionalPodMetadata"] = map[string]any{"labels": labels}
		}
		return u("extensions.agents.x-k8s.io/v1beta1", "SandboxClaim", name, "", spec)
	}
	const classPolicy, sandboxPolicy = "ValidatingAdmissionPolicy 'boxe-class-label'", "ValidatingAdmissionPolicy 'boxe-sandbox-label'"
	dry := metav1.CreateOptions{DryRun: []string{"All"}}
	deadline := time.Now().Add(60 * time.Second)
	for {
		_, err1 := claims(as("alice")).Create(ctx, claim("c", map[string]any{"boxe.dev/class": "agent"}), dry)
		_, err2 := claims(as("alice")).Create(ctx, claim("c", map[string]any{"boxe.dev/sandbox": "victim"}), dry)
		if err1 != nil && strings.Contains(err1.Error(), classPolicy) && err2 != nil && strings.Contains(err2.Error(), sandboxPolicy) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("policies not in effect: %v; %v", err1, err2)
		}
		time.Sleep(200 * time.Millisecond)
	}
	for _, who := range []struct {
		name string
		d    dynamic.Interface
	}{
		{"alice", as("alice")}, {"a cluster admin", admin}, {"boxe-controller", as(controllerSA)}, {"agent-sandbox", as(agentSandboxSA)},
	} {
		for _, tc := range []struct {
			label, value, policy string
		}{
			{"boxe.dev/class", "agent", classPolicy},
			{"boxe.dev/class", "", classPolicy},
			{"boxe.dev/sandbox", "victim", sandboxPolicy},
		} {
			_, err := claims(who.d).Create(ctx, claim("c", map[string]any{"x": "y", tc.label: tc.value}), dry)
			if err == nil || !strings.Contains(err.Error(), tc.policy) {
				t.Errorf("a claim by %s with %s=%q in spec.additionalPodMetadata.labels: %v, want refused by %s", who.name, tc.label, tc.value, err, tc.policy)
			}
		}
	}
	if _, err := claims(as("alice")).Create(ctx, claim("c", map[string]any{"x": "y"}), dry); err != nil {
		t.Errorf("a claim with other pod labels: %v", err)
	}
	if _, err := claims(as("alice")).Create(ctx, claim("c", nil), dry); err != nil {
		t.Errorf("a claim without pod metadata: %v", err)
	}
	sb := &v1alpha1.Sandbox{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "a", UID: "boxe-uid-1"}}
	if _, err := claims(as(controllerSA)).Create(ctx, NewClaim(sb, "alice", "boxe-boxe-uid-1"), dry); err != nil {
		t.Errorf("boxe-controller's own claim: %v", err)
	}
	// Updates: adding either label is refused, for anyone.
	plain, err := claims(as("alice")).Create(ctx, claim("plain", map[string]any{"x": "y"}), metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for label, policy := range map[string]string{"boxe.dev/class": classPolicy, "boxe.dev/sandbox": sandboxPolicy} {
		add := plain.DeepCopy()
		_ = unstructured.SetNestedField(add.Object, "agent", "spec", "additionalPodMetadata", "labels", label)
		if _, err := claims(admin).Update(ctx, add, metav1.UpdateOptions{DryRun: []string{"All"}}); err == nil || !strings.Contains(err.Error(), policy) {
			t.Errorf("a cluster admin adding %s to a claim's pod labels: %v, want refused by %s", label, err, policy)
		}
	}
	keep := plain.DeepCopy()
	keep.SetAnnotations(map[string]string{"note": "x"})
	if _, err := claims(as("alice")).Update(ctx, keep, metav1.UpdateOptions{DryRun: []string{"All"}}); err != nil {
		t.Errorf("an unrelated update: %v", err)
	}
}

// TestSandboxOwnerGuard: only agent-sandbox's controller may create a pod
// with an owner reference to an agent-sandbox Sandbox, controller or not,
// or add one by update (boxe-sandbox-owner): a pod owned by a Sandbox binds
// as it. Cluster admins and boxe-controller are refused too; other owners
// are not affected, and an update that adds no such reference is not
// checked.
func TestSandboxOwnerGuard(t *testing.T) {
	cfg, admin, kube := startAdmission(t, "../../deploy/charts/boxe/templates/boxe-sandbox-class.yaml")
	ctx := context.Background()
	if _, err := kube.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := kube.CoreV1().ServiceAccounts(ns).Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "default"}}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	as := func(user string) dynamic.Interface {
		c := rest.CopyConfig(cfg)
		c.Impersonate = rest.ImpersonationConfig{UserName: user, Groups: []string{"system:masters", "system:authenticated"}}
		return dynamic.NewForConfigOrDie(c)
	}
	const (
		agentSandboxSA = "system:serviceaccount:agent-sandbox-system:agent-sandbox-controller"
		policy         = "ValidatingAdmissionPolicy 'boxe-sandbox-owner'"
	)
	sandboxOwner := func(uid string, controller bool) map[string]any {
		return map[string]any{"apiVersion": "agents.x-k8s.io/v1beta1", "kind": "Sandbox", "name": "victim", "uid": uid, "controller": controller}
	}
	pod := func(owners ...map[string]any) *unstructured.Unstructured {
		o := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "v1", "kind": "Pod",
			"metadata": map[string]any{"name": "victim", "namespace": ns},
			"spec":     map[string]any{"containers": []any{map[string]any{"name": "main", "image": "x"}}}}}
		if len(owners) > 0 {
			refs := make([]any, len(owners))
			for i, r := range owners {
				refs[i] = r
			}
			o.Object["metadata"].(map[string]any)["ownerReferences"] = refs
		}
		return o
	}
	pods := func(d dynamic.Interface) dynamic.ResourceInterface {
		return d.Resource(schema.GroupVersionResource{Version: "v1", Resource: "pods"}).Namespace(ns)
	}
	dry := metav1.CreateOptions{DryRun: []string{"All"}}
	deadline := time.Now().Add(60 * time.Second)
	for {
		_, err := pods(as("alice")).Create(ctx, pod(sandboxOwner("sbx-uid", true)), dry)
		if err != nil && strings.Contains(err.Error(), policy) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("policy not in effect: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
	replicaSet := map[string]any{"apiVersion": "apps/v1", "kind": "ReplicaSet", "name": "rs", "uid": "rs-uid", "controller": true}
	for _, tc := range []struct {
		desc   string
		who    dynamic.Interface
		obj    *unstructured.Unstructured
		allows bool
	}{
		{"alice, a Sandbox controller owner", as("alice"), pod(sandboxOwner("sbx-uid", true)), false},
		{"alice, a Sandbox owner that is not the controller", as("alice"), pod(sandboxOwner("sbx-uid", false)), false},
		{"alice, a Sandbox owner beside a ReplicaSet", as("alice"), pod(replicaSet, sandboxOwner("sbx-uid", false)), false},
		{"cluster-admin, a Sandbox controller owner", admin, pod(sandboxOwner("sbx-uid", true)), false},
		{"boxe-controller, a Sandbox controller owner", as(controllerSA), pod(sandboxOwner("sbx-uid", true)), false},
		{"agent-sandbox's controller, a Sandbox controller owner", as(agentSandboxSA), pod(sandboxOwner("sbx-uid", true)), true},
		{"alice, a ReplicaSet owner", as("alice"), pod(replicaSet), true},
		{"alice, no owner", as("alice"), pod(), true},
	} {
		_, err := pods(tc.who).Create(ctx, tc.obj, dry)
		switch {
		case tc.allows && err != nil:
			t.Errorf("%s: refused: %v", tc.desc, err)
		case !tc.allows && (err == nil || !strings.Contains(err.Error(), policy) ||
			!strings.Contains(err.Error(), "only the agent-sandbox controller may give a pod an owner reference to Sandbox victim")):
			t.Errorf("%s: %v, want refused by boxe-sandbox-owner", tc.desc, err)
		}
	}

	// Updates: adding a Sandbox owner, or changing its UID, is refused for
	// anyone but agent-sandbox's controller; keeping or removing one is not
	// checked.
	plain, err := pods(as("alice")).Create(ctx, pod(), metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	add := plain.DeepCopy()
	_ = unstructured.SetNestedSlice(add.Object, []any{sandboxOwner("sbx-uid", true)}, "metadata", "ownerReferences")
	upd := metav1.UpdateOptions{DryRun: []string{"All"}}
	if _, err := pods(as("alice")).Update(ctx, add, upd); err == nil || !strings.Contains(err.Error(), policy) {
		t.Errorf("alice added a Sandbox owner: %v, want refused", err)
	}
	if _, err := pods(admin).Update(ctx, add, upd); err == nil || !strings.Contains(err.Error(), policy) {
		t.Errorf("cluster-admin added a Sandbox owner: %v, want refused", err)
	}
	if _, err := pods(as(agentSandboxSA)).Update(ctx, add, upd); err != nil {
		t.Errorf("agent-sandbox's controller added a Sandbox owner: %v", err)
	}
	if err := pods(admin).Delete(ctx, "victim", metav1.DeleteOptions{GracePeriodSeconds: new(int64)}); err != nil {
		t.Fatal(err)
	}
	owned, err := pods(as(agentSandboxSA)).Create(ctx, pod(sandboxOwner("sbx-uid", true)), metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	keep := owned.DeepCopy()
	keep.SetLabels(map[string]string{"note": "x"})
	if _, err := pods(as("alice")).Update(ctx, keep, upd); err != nil {
		t.Errorf("an update keeping the Sandbox owner: %v", err)
	}
	drop := owned.DeepCopy()
	unstructured.RemoveNestedField(drop.Object, "metadata", "ownerReferences")
	if _, err := pods(as("alice")).Update(ctx, drop, upd); err != nil {
		t.Errorf("an update removing the Sandbox owner: %v", err)
	}
	swap := owned.DeepCopy()
	_ = unstructured.SetNestedSlice(swap.Object, []any{sandboxOwner("other-uid", true)}, "metadata", "ownerReferences")
	if _, err := pods(as("alice")).Update(ctx, swap, upd); err == nil || !strings.Contains(err.Error(), policy) {
		t.Errorf("alice changed the Sandbox owner's UID: %v, want refused", err)
	}
}
