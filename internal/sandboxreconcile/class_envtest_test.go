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
	utilyaml "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/sandboxbinding"
	"github.com/boxeai/boxe/internal/sandboxcli"
)

const controllerSA = "system:serviceaccount:boxe-system:boxe-controller"

func decodeAll(t *testing.T, b []byte) []*unstructured.Unstructured {
	t.Helper()
	var out []*unstructured.Unstructured
	dec := utilyaml.NewYAMLOrJSONDecoder(bytes.NewReader(b), 4096)
	for {
		u := &unstructured.Unstructured{}
		if err := dec.Decode(&u.Object); err != nil {
			break
		}
		if len(u.Object) > 0 {
			out = append(out, u)
		}
	}
	return out
}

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

// TestSandboxClassUse proves the use grant: the CEL authorizer check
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

// TestClassLabelGuard: only agent-sandbox's controller puts boxe.ai/class
// on a pod, copying it from a template boxe-controller rendered; anyone
// else, cluster admins and boxe-controller included, is refused. An update
// that keeps it is not checked.
func TestClassLabelGuard(t *testing.T) {
	cfg, admin, kube := startAdmission(t, "../../deploy/charts/boxe/templates/boxe-sandbox-class.yaml")
	ctx := context.Background()
	if _, err := kube.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := kube.CoreV1().ServiceAccounts(ns).Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "default"}}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	pods, as := podClients(cfg)
	const (
		agentSandboxSA = "system:serviceaccount:agent-sandbox-system:agent-sandbox-controller"
		policy         = "ValidatingAdmissionPolicy 'boxe-class-label'"
	)
	dry := metav1.CreateOptions{DryRun: []string{"All"}}
	deadline := time.Now().Add(60 * time.Second)
	for {
		_, err := pods(as("alice")).Create(ctx, labelledPod("p", "boxe.ai/class", "agent"), dry)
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
		{"a pod by alice", as("alice"), labelledPod("p", "boxe.ai/class", "agent"), false},
		{"a pod by a cluster admin", admin, labelledPod("p", "boxe.ai/class", "agent"), false},
		{"a pod by boxe-controller", as(controllerSA), labelledPod("p", "boxe.ai/class", "agent"), false},
		{"a pod by agent-sandbox", as(agentSandboxSA), labelledPod("p", "boxe.ai/class", "agent"), true},
		{"a pod without it", as("alice"), labelledPod("p", "", ""), true},
	} {
		_, err := pods(tc.who).Create(ctx, tc.obj, dry)
		switch {
		case tc.allows && err != nil:
			t.Errorf("%s: refused: %v", tc.desc, err)
		case !tc.allows && (err == nil || !strings.Contains(err.Error(), policy)):
			t.Errorf("%s: %v, want refused by boxe-class-label", tc.desc, err)
		}
	}
	// Updates: keeping the label passes for anyone; adding or changing it
	// does not.
	created, err := pods(as(agentSandboxSA)).Create(ctx, labelledPod("p", "boxe.ai/class", "agent"), metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	upd := metav1.UpdateOptions{DryRun: []string{"All"}}
	keep := created.DeepCopy()
	keep.SetAnnotations(map[string]string{"note": "x"})
	if _, err := pods(as("alice")).Update(ctx, keep, upd); err != nil {
		t.Errorf("an update keeping the label: %v", err)
	}
	change := created.DeepCopy()
	change.SetLabels(map[string]string{"boxe.ai/class": "docker"})
	if _, err := pods(as("alice")).Update(ctx, change, upd); err == nil || !strings.Contains(err.Error(), policy) {
		t.Errorf("alice changed the class label: %v", err)
	}
	plain, err := pods(as("alice")).Create(ctx, labelledPod("plain", "", ""), metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	plain.SetLabels(map[string]string{"boxe.ai/class": "agent"})
	if _, err := pods(as("alice")).Update(ctx, plain, upd); err == nil || !strings.Contains(err.Error(), policy) {
		t.Errorf("alice added the class label: %v", err)
	}
}

// TestClassOwnLabelGuard: on a Sandbox's pod, only agent-sandbox's
// controller adds or changes a boxe.ai/ label a class may define: a policy
// selects on them like on boxe.ai/class. Keeping or removing one passes, and
// a pod that is no Sandbox's may carry them (the components' own do).
func TestClassOwnLabelGuard(t *testing.T) {
	cfg, admin, kube := startAdmission(t, "../../deploy/charts/boxe/templates/boxe-sandbox-class.yaml")
	ctx := context.Background()
	if _, err := kube.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := kube.CoreV1().ServiceAccounts(ns).Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "default"}}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	pods, as := podClients(cfg)
	const (
		agentSandboxSA = "system:serviceaccount:agent-sandbox-system:agent-sandbox-controller"
		policy         = "ValidatingAdmissionPolicy 'boxe-class-label'"
		tier           = "boxe.ai/tier"
	)
	sandboxPod := func(name string, labels map[string]string) *unstructured.Unstructured {
		o := labelledPod(name, "", "")
		o.SetLabels(labels)
		o.SetOwnerReferences([]metav1.OwnerReference{{APIVersion: "agents.x-k8s.io/v1alpha1", Kind: "Sandbox",
			Name: name, UID: "11111111-2222-3333-4444-555555555555", Controller: ptr(true)}})
		return o
	}
	// The pod agent-sandbox made for a Sandbox of a class with tier=basic.
	// Created once both policies of the template are in effect: this one
	// refuses alice's class label, boxe-sandbox-owner her owner reference.
	var created *unstructured.Unstructured
	deadline := time.Now().Add(60 * time.Second)
	for {
		_, errLabel := pods(as("alice")).Create(ctx, labelledPod("probe", "boxe.ai/class", "agent"), metav1.CreateOptions{DryRun: []string{"All"}})
		_, errOwner := pods(as("alice")).Create(ctx, sandboxPod("probe", nil), metav1.CreateOptions{DryRun: []string{"All"}})
		if errLabel != nil && strings.Contains(errLabel.Error(), policy) && errOwner != nil && strings.Contains(errOwner.Error(), "boxe-sandbox-owner") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("policies not in effect: %v; %v", errLabel, errOwner)
		}
		time.Sleep(200 * time.Millisecond)
	}
	created, err := pods(as(agentSandboxSA)).Create(ctx, sandboxPod("sbx", map[string]string{"boxe.ai/class": "agent", tier: "basic", "app": "x"}), metav1.CreateOptions{})
	if err != nil {
		t.Fatalf("agent-sandbox creating a Sandbox pod with class labels: %v", err)
	}
	upd := metav1.UpdateOptions{DryRun: []string{"All"}}
	with := func(mutate func(map[string]string)) *unstructured.Unstructured {
		o := created.DeepCopy()
		l := o.GetLabels()
		mutate(l)
		o.SetLabels(l)
		return o
	}
	for _, tc := range []struct {
		desc   string
		who    dynamic.Interface
		obj    *unstructured.Unstructured
		allows bool
	}{
		{"alice changes a class label", as("alice"), with(func(l map[string]string) { l[tier] = "privileged" }), false},
		{"alice adds a class label", as("alice"), with(func(l map[string]string) { l["boxe.ai/team"] = "payments" }), false},
		{"a cluster admin changes a class label", admin, with(func(l map[string]string) { l[tier] = "privileged" }), false},
		{"boxe-controller changes a class label", as(controllerSA), with(func(l map[string]string) { l[tier] = "privileged" }), false},
		{"agent-sandbox changes a class label", as(agentSandboxSA), with(func(l map[string]string) { l[tier] = "privileged" }), true},
		{"alice keeps the class labels and changes another", as("alice"), with(func(l map[string]string) { l["app"] = "y" }), true},
		{"alice removes a class label", as("alice"), with(func(l map[string]string) { delete(l, tier) }), true},
	} {
		_, err := pods(tc.who).Update(ctx, tc.obj, upd)
		switch {
		case tc.allows && err != nil:
			t.Errorf("%s: refused: %v", tc.desc, err)
		case !tc.allows && (err == nil || !strings.Contains(err.Error(), policy) || !strings.Contains(err.Error(), "is a class label")):
			t.Errorf("%s: %v, want refused by boxe-class-label", tc.desc, err)
		}
	}
	// A pod that is no Sandbox's: its boxe.ai/ labels select nothing.
	if _, err := pods(as("alice")).Create(ctx, labelledPod("plain", tier, "privileged"), metav1.CreateOptions{DryRun: []string{"All"}}); err != nil {
		t.Errorf("a pod of no Sandbox with a boxe.ai/ label: %v", err)
	}
}

// TestSandboxLabelGuard: nobody puts boxe.ai/sandbox on a pod, not even
// agent-sandbox's controller; the binding derives it. An update that keeps
// it is not checked.
func TestSandboxLabelGuard(t *testing.T) {
	cfg, admin, kube := startAdmission(t, "../../deploy/charts/boxe/templates/boxe-sandbox-class.yaml")
	ctx := context.Background()
	if _, err := kube.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := kube.CoreV1().ServiceAccounts(ns).Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "default"}}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	pods, as := podClients(cfg)
	const (
		agentSandboxSA = "system:serviceaccount:agent-sandbox-system:agent-sandbox-controller"
		policy         = "ValidatingAdmissionPolicy 'boxe-sandbox-label'"
	)
	dry := metav1.CreateOptions{DryRun: []string{"All"}}
	deadline := time.Now().Add(60 * time.Second)
	for {
		_, err := pods(as("alice")).Create(ctx, labelledPod("p", "boxe.ai/sandbox", "victim"), dry)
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
		{"a pod by agent-sandbox", as(agentSandboxSA), labelledPod("p", "boxe.ai/sandbox", "victim"), false},
		{"a pod by a cluster admin", admin, labelledPod("p", "boxe.ai/sandbox", "victim"), false},
		{"a pod by alice", as("alice"), labelledPod("p", "boxe.ai/sandbox", "victim"), false},
		{"a pod with it empty", as("alice"), labelledPod("p", "boxe.ai/sandbox", ""), false},
		{"a pod without it", as("alice"), labelledPod("p", "", ""), true},
	} {
		_, err := pods(tc.who).Create(ctx, tc.obj, dry)
		switch {
		case tc.allows && err != nil:
			t.Errorf("%s: refused: %v", tc.desc, err)
		case !tc.allows && (err == nil || !strings.Contains(err.Error(), policy)):
			t.Errorf("%s: %v, want refused by boxe-sandbox-label", tc.desc, err)
		}
	}

	// Updates: adding or changing it is refused; keeping one that predates
	// the policy is not (here a pod made before the binding existed is
	// stood in for by deleting and re-creating the binding).
	upd := metav1.UpdateOptions{DryRun: []string{"All"}}
	plain, err := pods(as("alice")).Create(ctx, labelledPod("plain", "", ""), metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	plain.SetLabels(map[string]string{"boxe.ai/sandbox": "victim"})
	if _, err := pods(as(agentSandboxSA)).Update(ctx, plain, upd); err == nil || !strings.Contains(err.Error(), policy) {
		t.Errorf("agent-sandbox added the label: %v", err)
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
		if old, err = pods(as("alice")).Create(ctx, labelledPod("old", "boxe.ai/sandbox", "victim"), metav1.CreateOptions{}); err == nil {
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
	change.SetLabels(map[string]string{"boxe.ai/sandbox": "other"})
	for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		_, err := pods(as("alice")).Update(ctx, change, upd)
		if err != nil && strings.Contains(err.Error(), policy) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("changing the label: %v, want refused", err)
		}
	}
	keep := old.DeepCopy()
	keep.SetAnnotations(map[string]string{"note": "x"})
	if _, err := pods(as("alice")).Update(ctx, keep, upd); err != nil {
		t.Errorf("an update keeping the label: %v", err)
	}
}

// podClients returns the pods of ns as a client, and a client impersonating
// a user in system:masters, so that RBAC never refuses.
func podClients(cfg *rest.Config) (func(dynamic.Interface) dynamic.ResourceInterface, func(string) dynamic.Interface) {
	return func(d dynamic.Interface) dynamic.ResourceInterface {
			return d.Resource(schema.GroupVersionResource{Version: "v1", Resource: "pods"}).Namespace(ns)
		}, func(user string) dynamic.Interface {
			c := rest.CopyConfig(cfg)
			c.Impersonate = rest.ImpersonationConfig{UserName: user, Groups: []string{"system:masters", "system:authenticated"}}
			return dynamic.NewForConfigOrDie(c)
		}
}

// labelledPod is a pod named name carrying label key=value (none if key is
// empty).
func labelledPod(name, key, value string) *unstructured.Unstructured {
	o := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": name, "namespace": ns},
		"spec":     map[string]any{"containers": []any{map[string]any{"name": "main", "image": "x"}}}}}
	if key != "" {
		o.SetLabels(map[string]string{key: value})
	}
	return o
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
			strings.Contains(err.Error(), "create a Sandbox of a SandboxClass instead")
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
	owner := []any{map[string]any{"apiVersion": "boxe.ai/v1alpha1", "kind": "Sandbox", "name": "x", "uid": "boxe-uid", "controller": true}}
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
			"a label":       func(o *unstructured.Unstructured) { o.SetLabels(map[string]string{"boxe.ai/class": "agent"}) },
			"an annotation": func(o *unstructured.Unstructured) { o.SetAnnotations(map[string]string{"boxe.ai/creator": "bob"}) },
			"an owner": func(o *unstructured.Unstructured) {
				_ = unstructured.SetNestedSlice(o.Object, append([]any{map[string]any{"apiVersion": "v1", "kind": "ConfigMap", "name": "y", "uid": "cm-uid"}}, owner...), "metadata", "ownerReferences")
			},
			"an owner controller flag": func(o *unstructured.Unstructured) {
				_ = unstructured.SetNestedSlice(o.Object, []any{map[string]any{"apiVersion": "boxe.ai/v1alpha1", "kind": "Sandbox", "name": "x", "uid": "boxe-uid", "controller": false}}, "metadata", "ownerReferences")
			},
			"an owner blockOwnerDeletion flag": func(o *unstructured.Unstructured) {
				_ = unstructured.SetNestedSlice(o.Object, []any{map[string]any{"apiVersion": "boxe.ai/v1alpha1", "kind": "Sandbox", "name": "x", "uid": "boxe-uid", "controller": true, "blockOwnerDeletion": true}}, "metadata", "ownerReferences")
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
