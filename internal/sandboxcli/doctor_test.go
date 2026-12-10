package sandboxcli

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	certsv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	nodev1 "k8s.io/api/node/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	clienttesting "k8s.io/client-go/testing"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/capublish"
	"github.com/boxeai/boxe/internal/fence"
	"github.com/boxeai/boxe/internal/installsettings"
	"github.com/boxeai/boxe/internal/sandboxbinding"
)

const (
	sysNS       = installsettings.Namespace
	publicRoots = "boxe.ai:public-roots:mozilla"
)

func deploymentObj(name string, replicas, available int32) *appsv1.Deployment {
	return &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: sysNS, Name: name},
		Spec:   appsv1.DeploymentSpec{Replicas: &replicas},
		Status: appsv1.DeploymentStatus{AvailableReplicas: available}}
}

// nodeObj is a sandbox node, Ready and tainted.
func nodeObj(name string) *corev1.Node {
	return &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: name, Labels: map[string]string{"boxe.ai/sandbox-node": "true"}},
		Spec:       corev1.NodeSpec{Taints: []corev1.Taint{{Key: "boxe.ai/sandbox-node", Value: "true", Effect: corev1.TaintEffectNoSchedule}}},
		Status:     corev1.NodeStatus{Conditions: []corev1.NodeCondition{{Type: corev1.NodeReady, Status: corev1.ConditionTrue}}},
	}
}

func bundleObj(name, signer string) *certsv1.ClusterTrustBundle {
	return &certsv1.ClusterTrustBundle{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: certsv1.ClusterTrustBundleSpec{SignerName: signer}}
}

func apiResources(groupVersion string, names ...string) *metav1.APIResourceList {
	l := &metav1.APIResourceList{GroupVersion: groupVersion}
	for _, n := range names {
		l.APIResources = append(l.APIResources, metav1.APIResource{Name: n})
	}
	return l
}

// healthyInstall is the standard world on a healthy install with AWS add-ons
// enabled: boxe's APIs served, the install settings, every component
// available, the RuntimeClass, a sandbox node, the trust bundles, and
// namespace research enabled and fenced. The user may use every class.
func healthyInstall(t *testing.T) *world {
	t.Helper()
	o := standard(t)
	o.kube = append(o.kube,
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: sysNS, Name: installsettings.Name},
			Data: map[string]string{
				installsettings.KeyTrustDomain:           testTD,
				installsettings.KeySandboxRuntimeClasses: "kata-qemu",
				installsettings.KeyCredentialProviders:   `[{"name":"k8s.boxe.ai"},{"name":"aws.boxe.ai"}]`,
			}},
		&nodev1.RuntimeClass{ObjectMeta: metav1.ObjectMeta{Name: "kata-qemu"}, Handler: "kata-qemu"},
		nodeObj(testNode),
		bundleObj(bundleComponentIdentity, "boxe.ai/component-identity"),
		bundleObj(bundleEgressMITM, "boxe.ai/egress-mitm"),
		bundleObj(bundleGuestTrust, "boxe.ai/guest-trust"),
		bundleObj(publicRoots, publicRootsSigner),
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testNS, Labels: map[string]string{labelEnabled: "true", sandboxbinding.LabelFenced: "true"}}},
	)
	for _, name := range slices.Concat(coreComponents, optionalComponents) {
		o.kube = append(o.kube, deploymentObj(name, 2, 2))
	}
	w := newWorld(t, o)
	w.kube.Resources = []*metav1.APIResourceList{
		apiResources(v1alpha1.GroupVersion.String(), "sandboxes", "sandboxclasses", "egresspolicies"),
	}
	w.allowUse(true)
	return w
}

// allowUse answers every SelfSubjectAccessReview with allowed.
func (w *world) allowUse(allowed bool) {
	w.kube.PrependReactor("create", "selfsubjectaccessreviews", func(a clienttesting.Action) (bool, runtime.Object, error) {
		r := a.(clienttesting.CreateAction).GetObject().(*authorizationv1.SelfSubjectAccessReview)
		r.Status.Allowed = allowed
		return true, r, nil
	})
}

// forbid makes the fake refuse verb on resource as RBAC does.
func forbid(f *clienttesting.Fake, verb, resource string) {
	f.PrependReactor(verb, resource, func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: resource}, "", errors.New("RBAC says no"))
	})
}

// doctor runs "boxectl doctor" with args and decodes its JSON output.
func (w *world) doctor(args ...string) (int, Diagnosis, string) {
	w.t.Helper()
	env, out, errOut := w.env("")
	code := RunDoctor(append([]string{"-o", "json"}, args...), env)
	var d Diagnosis
	if out.Len() > 0 {
		if err := json.Unmarshal(out.Bytes(), &d); err != nil {
			w.t.Fatalf("output is not a Diagnosis: %v\n%s", err, out)
		}
	}
	return code, d, errOut.String()
}

func findCheck(t *testing.T, d Diagnosis, name string) Check {
	t.Helper()
	i := slices.IndexFunc(d.Checks, func(c Check) bool { return c.Name == name })
	if i < 0 {
		t.Fatalf("no check %q in %+v", name, d.Checks)
	}
	return d.Checks[i]
}

func TestDoctorHealthyInstall(t *testing.T) {
	w := healthyInstall(t)
	code, d, errOut := w.doctor()
	if code != ExitOK || !d.OK || d.Namespace != testNS {
		t.Fatalf("exit %d, ok %v, namespace %q: %s", code, d.OK, d.Namespace, errOut)
	}
	want := []string{"api", "install-settings", "components", "runtime-classes", "sandbox-nodes",
		"trust-bundles", "namespace", "sandbox-classes", "egress-policies"}
	var got []string
	for _, c := range d.Checks {
		got = append(got, c.Name)
		if c.Status != CheckOK || c.Finding == "" || c.Fix != "" {
			t.Errorf("check %+v, want ok with a finding and no fix", c)
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("checks %v, want %v", got, want)
	}
	if f := findCheck(t, d, "install-settings").Finding; f != "trust domain boxe.local, sandboxRuntimeClasses kata-qemu" {
		t.Errorf("install-settings finding %q", f)
	}
}

// doctor never writes: the one create it sends is the access review that
// asks what the user may do, which stores nothing.
func TestDoctorOnlyReads(t *testing.T) {
	w := healthyInstall(t)
	// Drop the fixture's own setup writes.
	w.kube.ClearActions()
	w.dyn.ClearActions()
	if code, _, errOut := w.doctor(); code != ExitOK {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	sent := append(w.kube.Actions(), w.dyn.Actions()...)
	if len(sent) == 0 {
		t.Fatal("doctor sent nothing")
	}
	for _, a := range sent {
		verb, resource := a.GetVerb(), a.GetResource().Resource
		if verb != "get" && verb != "list" && (verb != "create" || resource != "selfsubjectaccessreviews") {
			t.Errorf("doctor sent %s %s", verb, resource)
		}
	}
}

func TestDoctorChecks(t *testing.T) {
	ctx := context.Background()
	must := func(t *testing.T, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	setDeployment := func(name string, replicas, available int32) func(*testing.T, *world) {
		return func(t *testing.T, w *world) {
			_, err := w.kube.AppsV1().Deployments(sysNS).Update(ctx, deploymentObj(name, replicas, available), metav1.UpdateOptions{})
			must(t, err)
		}
	}
	setSettings := func(data map[string]string) func(*testing.T, *world) {
		return func(t *testing.T, w *world) {
			_, err := w.kube.CoreV1().ConfigMaps(sysNS).Update(ctx, &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Namespace: sysNS, Name: installsettings.Name}, Data: data}, metav1.UpdateOptions{})
			must(t, err)
		}
	}
	setNode := func(edit func(*corev1.Node)) func(*testing.T, *world) {
		return func(t *testing.T, w *world) {
			n := nodeObj(testNode)
			edit(n)
			_, err := w.kube.CoreV1().Nodes().Update(ctx, n, metav1.UpdateOptions{})
			must(t, err)
		}
	}
	untaint := func(n *corev1.Node) { n.Spec.Taints = nil }
	setNamespaceLabels := func(labels map[string]string) func(*testing.T, *world) {
		return func(t *testing.T, w *world) {
			_, err := w.kube.CoreV1().Namespaces().Update(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testNS, Labels: labels}}, metav1.UpdateOptions{})
			must(t, err)
		}
	}
	deleteBundle := func(name string) func(*testing.T, *world) {
		return func(t *testing.T, w *world) {
			must(t, w.kube.CertificatesV1().ClusterTrustBundles().Delete(ctx, name, metav1.DeleteOptions{}))
		}
	}
	forbidKube := func(verb, resource string) func(*testing.T, *world) {
		return func(_ *testing.T, w *world) { forbid(&w.kube.Fake, verb, resource) }
	}
	forbidDyn := func(verb, resource string) func(*testing.T, *world) {
		return func(_ *testing.T, w *world) { forbid(&w.dyn.Fake, verb, resource) }
	}

	for _, tc := range []struct {
		name string
		// arrange breaks one thing in a healthy install.
		arrange func(*testing.T, *world)
		check   string
		status  CheckStatus
		// finding and fix are substrings; an empty fix means none is given.
		finding, fix string
	}{
		{name: "api group not served", check: "api", status: CheckFail,
			arrange: func(_ *testing.T, w *world) { w.kube.Resources = w.kube.Resources[1:] },
			finding: "does not serve boxe.ai/v1alpha1", fix: "deploy/charts/boxe/crds/"},
		{name: "api kind not served", check: "api", status: CheckFail,
			arrange: func(_ *testing.T, w *world) {
				w.kube.Resources[0] = apiResources(v1alpha1.GroupVersion.String(), "sandboxes", "sandboxclasses")
			},
			finding: "does not serve egresspolicies.boxe.ai", fix: "deploy/charts/boxe/crds/"},
		{name: "api discovery refused", check: "api", status: CheckUnknown,
			arrange: forbidKube("get", "resource"), finding: "cannot discover the resources of boxe.ai/v1alpha1: Forbidden"},

		{name: "install settings missing", check: "install-settings", status: CheckFail,
			arrange: func(t *testing.T, w *world) {
				must(t, w.kube.CoreV1().ConfigMaps(sysNS).Delete(ctx, installsettings.Name, metav1.DeleteOptions{}))
			},
			finding: "ConfigMap boxe-system/boxe-install does not exist", fix: "helm upgrade --install boxe"},
		{name: "install settings lack a key", check: "install-settings", status: CheckFail,
			arrange: setSettings(map[string]string{installsettings.KeyTrustDomain: testTD}),
			finding: "has no key sandboxRuntimeClasses", fix: "upgrade the release"},
		{name: "install settings do not parse", check: "install-settings", status: CheckFail,
			arrange: setSettings(map[string]string{installsettings.KeyTrustDomain: testTD, installsettings.KeySandboxRuntimeClasses: "kata-qemu, kata-clh"}),
			finding: "is not a RuntimeClass name", fix: "upgrade the release"},
		{name: "install settings refused", check: "install-settings", status: CheckUnknown,
			arrange: forbidKube("get", "configmaps"), finding: "cannot get configmaps boxe-system/boxe-install: Forbidden"},
		{name: "runtime classes unknown without settings", check: "runtime-classes", status: CheckUnknown,
			arrange: forbidKube("get", "configmaps"), finding: "install settings are not known"},

		{name: "component not installed", check: "components", status: CheckFail,
			arrange: func(t *testing.T, w *world) {
				must(t, w.kube.AppsV1().Deployments(sysNS).Delete(ctx, "boxe-identity", metav1.DeleteOptions{}))
			},
			finding: "5 of 6 Deployments available: boxe-identity not installed", fix: "helm upgrade --install boxe"},
		{name: "component short of replicas", check: "components", status: CheckFail,
			arrange: setDeployment("boxe-egress", 2, 1),
			finding: "5 of 6 Deployments available: boxe-egress has 1 of 2 replicas available", fix: "kubectl -n boxe-system describe"},
		{name: "component scaled to zero", check: "components", status: CheckFail,
			arrange: setDeployment("boxe-controller", 0, 0),
			finding: "boxe-controller has 0 of 0 replicas available", fix: "kubectl -n boxe-system describe"},
		{name: "components refused", check: "components", status: CheckUnknown,
			arrange: forbidKube("list", "deployments"), finding: "cannot list deployments.apps in boxe-system: Forbidden"},
		{name: "default 4-component install without add-ons", check: "components", status: CheckOK,
			arrange: func(t *testing.T, w *world) {
				setSettings(map[string]string{
					installsettings.KeyTrustDomain:           testTD,
					installsettings.KeySandboxRuntimeClasses: "kata-qemu",
					installsettings.KeyCredentialProviders:   `[{"name":"k8s.boxe.ai"}]`,
				})(t, w)
				for _, opt := range optionalComponents {
					must(t, w.kube.AppsV1().Deployments(sysNS).Delete(ctx, opt, metav1.DeleteOptions{}))
				}
			},
			finding: "4 of 4 Deployments available"},
		{name: "installed optional identity add-on unhealthy", check: "components", status: CheckFail,
			arrange: func(t *testing.T, w *world) {
				setSettings(map[string]string{
					installsettings.KeyTrustDomain:           testTD,
					installsettings.KeySandboxRuntimeClasses: "kata-qemu",
					installsettings.KeyCredentialProviders:   `[{"name":"k8s.boxe.ai"}]`,
				})(t, w)
				must(t, w.kube.AppsV1().Deployments(sysNS).Delete(ctx, "boxe-credprovider-aws", metav1.DeleteOptions{}))
				setDeployment("boxe-identity", 2, 0)(t, w)
			},
			finding: "4 of 5 Deployments available: boxe-identity has 0 of 2 replicas available", fix: "kubectl -n boxe-system describe"},

		{name: "runtime class missing", check: "runtime-classes", status: CheckFail,
			arrange: setSettings(map[string]string{installsettings.KeyTrustDomain: testTD, installsettings.KeySandboxRuntimeClasses: "kata-qemu,kata-clh"}),
			finding: "RuntimeClass kata-clh named in sandboxRuntimeClasses does not exist", fix: "settings.sandboxRuntimeClasses"},
		{name: "runtime classes refused", check: "runtime-classes", status: CheckUnknown,
			arrange: forbidKube("get", "runtimeclasses"), finding: "cannot get runtimeclasses.node.k8s.io kata-qemu: Forbidden"},

		{name: "no sandbox node", check: "sandbox-nodes", status: CheckFail,
			arrange: setNode(func(n *corev1.Node) { n.Labels = nil }),
			finding: "no node is labelled boxe.ai/sandbox-node=true", fix: "kubectl taint node <node> boxe.ai/sandbox-node=true:NoSchedule"},
		{name: "sandbox node not Ready", check: "sandbox-nodes", status: CheckFail,
			arrange: setNode(func(n *corev1.Node) { n.Status.Conditions[0].Status = corev1.ConditionFalse }),
			finding: "0 of 1 sandbox nodes Ready and tainted: boxe-worker not Ready", fix: "kubectl describe node boxe-worker"},
		{name: "only sandbox node lacks the taint", check: "sandbox-nodes", status: CheckFail,
			arrange: setNode(untaint),
			finding: "0 of 1 sandbox nodes Ready and tainted: boxe-worker lacks the taint", fix: "kubectl taint node boxe-worker boxe.ai/sandbox-node=true:NoSchedule"},
		{name: "one sandbox node of two lacks the taint", check: "sandbox-nodes", status: CheckWarn,
			arrange: func(t *testing.T, w *world) {
				n := nodeObj("boxe-worker2")
				untaint(n)
				_, err := w.kube.CoreV1().Nodes().Create(ctx, n, metav1.CreateOptions{})
				must(t, err)
			},
			finding: "1 of 2 sandbox nodes Ready and tainted: boxe-worker2 lacks the taint", fix: "kubectl taint node boxe-worker2 boxe.ai/sandbox-node=true:NoSchedule"},
		{name: "nodes refused", check: "sandbox-nodes", status: CheckUnknown,
			arrange: forbidKube("list", "nodes"), finding: "cannot list nodes: Forbidden"},

		{name: "guest trust bundle missing", check: "trust-bundles", status: CheckFail,
			arrange: deleteBundle(bundleGuestTrust),
			finding: "ClusterTrustBundle boxe.ai:guest-trust:primary does not exist", fix: "deployment/boxe-ca-publish"},
		{name: "public roots missing", check: "trust-bundles", status: CheckFail,
			arrange: deleteBundle(publicRoots),
			finding: "no ClusterTrustBundle of signer boxe.ai/public-roots", fix: "hack/public-roots.sh"},
		{name: "trust bundles refused", check: "trust-bundles", status: CheckUnknown,
			arrange: forbidKube("list", "clustertrustbundles"), finding: "cannot list clustertrustbundles.certificates.k8s.io: Forbidden"},

		{name: "namespace missing", check: "namespace", status: CheckFail,
			arrange: func(t *testing.T, w *world) {
				must(t, w.kube.CoreV1().Namespaces().Delete(ctx, testNS, metav1.DeleteOptions{}))
			},
			finding: "namespace research does not exist", fix: "kubectl label namespace research boxe.ai/enabled=true"},
		{name: "namespace not opted in", check: "namespace", status: CheckFail,
			arrange: setNamespaceLabels(nil),
			finding: "research is not a sandbox namespace", fix: "kubectl label namespace research boxe.ai/enabled=true"},
		{name: "namespace enabled but not fenced", check: "namespace", status: CheckFail,
			arrange: setNamespaceLabels(map[string]string{labelEnabled: "true"}),
			finding: "research is enabled but not fenced", fix: "logs deployment/boxe-controller"},
		{name: "namespace fenced but no longer enabled", check: "namespace", status: CheckWarn,
			arrange: setNamespaceLabels(map[string]string{sandboxbinding.LabelFenced: "true"}),
			finding: "research is fenced, but no longer labelled boxe.ai/enabled=true", fix: "kubectl label namespace research boxe.ai/enabled=true"},
		{name: "namespace refused", check: "namespace", status: CheckUnknown,
			arrange: forbidKube("get", "namespaces"), finding: "cannot get namespaces research: Forbidden"},

		{name: "no SandboxClass exists", check: "sandbox-classes", status: CheckFail,
			arrange: func(t *testing.T, w *world) {
				must(t, w.dyn.Resource(ClassGVR).Delete(ctx, "coding", metav1.DeleteOptions{}))
			},
			finding: "no SandboxClass exists", fix: "docs/guides/sandboxes.md"},
		{name: "no SandboxClass usable", check: "sandbox-classes", status: CheckFail,
			arrange: func(_ *testing.T, w *world) { w.allowUse(false) },
			finding: "you may use none of the 1 SandboxClasses in research", fix: "grants the verb use on sandboxclasses.boxe.ai"},
		{name: "SandboxClasses refused", check: "sandbox-classes", status: CheckUnknown,
			arrange: forbidDyn("list", "sandboxclasses"), finding: "cannot list sandboxclasses.boxe.ai: Forbidden"},
		{name: "access review refused", check: "sandbox-classes", status: CheckUnknown,
			arrange: forbidKube("create", "selfsubjectaccessreviews"), finding: "cannot create selfsubjectaccessreviews.authorization.k8s.io: Forbidden"},

		{name: "no EgressPolicy", check: "egress-policies", status: CheckWarn,
			arrange: func(t *testing.T, w *world) {
				must(t, w.dyn.Resource(egressGVR).Namespace(testNS).Delete(ctx, "coding", metav1.DeleteOptions{}))
			},
			finding: "no EgressPolicy in research", fix: "docs/guides/egress.md"},
		{name: "EgressPolicy not Accepted", check: "egress-policies", status: CheckWarn,
			arrange: func(_ *testing.T, w *world) {
				w.setEgress(egressPol("broken", coding(), acceptedCond(metav1.ConditionFalse, v1alpha1.ReasonInvalid, "bad host", 1)))
			},
			finding: "1 of 2 EgressPolicies in research Accepted; not Accepted, so allowing nothing: broken", fix: "boxectl lint"},
		{name: "EgressPolicies refused", check: "egress-policies", status: CheckUnknown,
			arrange: forbidDyn("list", "egresspolicies"), finding: "cannot list egresspolicies.boxe.ai in research: Forbidden"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := healthyInstall(t)
			tc.arrange(t, w)
			code, d, errOut := w.doctor()
			got := findCheck(t, d, tc.check)
			if got.Status != tc.status || !strings.Contains(got.Finding, tc.finding) {
				t.Fatalf("check %+v, want %s with finding %q", got, tc.status, tc.finding)
			}
			if (tc.fix == "") != (got.Fix == "") || !strings.Contains(got.Fix, tc.fix) {
				t.Errorf("fix %q, want %q", got.Fix, tc.fix)
			}
			if strings.ContainsAny(got.Finding+got.Fix, "\n") {
				t.Errorf("finding and fix are one line each: %+v", got)
			}
			// Only a fail fails: a warn or an unknown exits 0.
			failed := slices.ContainsFunc(d.Checks, func(c Check) bool { return c.Status == CheckFail })
			wantCode := ExitOK
			if failed {
				wantCode = ExitFailed
			}
			if code != wantCode || d.OK == failed || failed != (tc.status == CheckFail) {
				t.Errorf("exit %d, ok %v with %s: %s", code, d.OK, tc.status, errOut)
			}
		})
	}
}

func TestDoctorNamespaceFlag(t *testing.T) {
	w := healthyInstall(t)
	code, d, _ := w.doctor("-n", "elsewhere")
	if code != ExitFailed || d.Namespace != "elsewhere" || findCheck(t, d, "namespace").Status != CheckFail {
		t.Fatalf("exit %d, %+v", code, d)
	}
	// The install's own checks do not depend on the namespace.
	if c := findCheck(t, d, "components"); c.Status != CheckOK {
		t.Errorf("components %+v", c)
	}
}

func TestDoctorJSONShape(t *testing.T) {
	w := healthyInstall(t)
	forbid(&w.kube.Fake, "list", "nodes")
	env, out, _ := w.env("")
	if code := RunDoctor([]string{"--output", "json"}, env); code != ExitOK {
		t.Fatalf("exit %d", code)
	}
	var got struct {
		Namespace *string           `json:"namespace"`
		OK        *bool             `json:"ok"`
		Checks    []map[string]*any `json:"checks"`
	}
	dec := json.NewDecoder(out)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&got); err != nil {
		t.Fatal(err)
	}
	if got.Namespace == nil || got.OK == nil || len(got.Checks) != 9 {
		t.Fatalf("output %s", out)
	}
	// Every check carries the same four keys, fix included when empty.
	for _, c := range got.Checks {
		if len(c) != 4 || c["name"] == nil || c["status"] == nil || c["finding"] == nil || c["fix"] == nil {
			t.Errorf("check %v, want exactly name, status, finding and fix", c)
		}
	}
}

func TestDoctorText(t *testing.T) {
	w := healthyInstall(t)
	if _, err := w.kube.AppsV1().Deployments(sysNS).Update(context.Background(), deploymentObj("boxe-egress", 2, 0), metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	forbid(&w.kube.Fake, "list", "nodes")
	env, out, errOut := w.env("")
	if code := RunDoctor(nil, env); code != ExitFailed {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	for _, want := range []string{
		"ok       api               sandboxes, sandboxclasses and egresspolicies are served at boxe.ai/v1alpha1\n",
		"fail     components        5 of 6 Deployments available: boxe-egress has 0 of 2 replicas available\n" +
			"                           fix: read why its pods are not Ready: kubectl -n boxe-system describe deployment,pods (docs/guides/operations.md)\n",
		"unknown  sandbox-nodes     cannot list nodes: Forbidden: ",
		"ok       egress-policies   1 of 1 EgressPolicies in research Accepted\n",
		"\n9 checks: 7 ok, 0 warn, 1 fail, 1 unknown\n",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if errOut.Len() != 0 {
		t.Errorf("stderr %q", errOut)
	}
}

// Usage errors exit 2 before any client is built; a client that cannot be
// built exits 1.
func TestDoctorUsageAndConnect(t *testing.T) {
	w := healthyInstall(t)
	for _, args := range [][]string{{"extra"}, {"-o", "yaml"}, {"-n", "BAD_NS"}, {"--bogus"}, {"--", "cmd"}} {
		env, _, _ := w.env("")
		if code := RunDoctor(args, env); code != ExitUsage || w.calls != 0 {
			t.Errorf("doctor %v: exit %d, %d clients built, want exit %d and none", args, code, w.calls, ExitUsage)
		}
	}
	env, _, errOut := w.env("")
	if code := RunDoctor([]string{"-h"}, env); code != ExitOK || !strings.Contains(errOut.String(), "Usage: boxectl doctor [-n <namespace>]") {
		t.Errorf("help: exit %d, %q", code, errOut)
	}
	env, _, errOut = w.env("")
	env.NewClients = func(Conn) (*Clients, error) { return nil, errors.New("kubeconfig: no such context") }
	if code := RunDoctor(nil, env); code != ExitFailed || !strings.Contains(errOut.String(), "boxectl doctor: kubeconfig: no such context") {
		t.Errorf("connect: exit %d, %q", code, errOut)
	}
}

// doctor names what a healthy install holds without importing the
// server-only packages that own those names; this holds each name to its
// owner, and the component list to the chart's Deployments.
func TestDoctorNamesMatchInstall(t *testing.T) {
	if labelEnabled != fence.LabelEnabled {
		t.Errorf("labelEnabled %q, internal/fence has %q", labelEnabled, fence.LabelEnabled)
	}
	for got, want := range map[string]string{
		bundleComponentIdentity: capublish.Known["component-identity"].TrustBundle,
		bundleEgressMITM:        capublish.Known["egress-mitm"].TrustBundle,
		bundleGuestTrust:        capublish.GuestTrustBundle,
		publicRootsSigner:       capublish.PublicRootsSigner,
	} {
		if got != want {
			t.Errorf("doctor has %q, internal/capublish has %q", got, want)
		}
	}
	if len(capublish.Known) != 2 {
		t.Errorf("internal/capublish publishes %d CAs; checkTrustBundles looks for two and the Guest bundle", len(capublish.Known))
	}

	templates, err := filepath.Glob("../../deploy/charts/boxe/templates/*.yaml")
	if err != nil || len(templates) == 0 {
		t.Fatalf("no chart templates: %v", err)
	}
	deployment := regexp.MustCompile(`(?m)^kind: Deployment\nmetadata: \{name: ([a-z0-9-]+), namespace: boxe-system\}`)
	var inChart []string
	for _, f := range templates {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range deployment.FindAllSubmatch(b, -1) {
			inChart = append(inChart, string(m[1]))
		}
	}
	slices.Sort(inChart)
	if want := slices.Sorted(slices.Values(slices.Concat(coreComponents, optionalComponents))); !slices.Equal(inChart, want) {
		t.Errorf("the chart installs Deployments %v, doctor checks %v", inChart, want)
	}
}
