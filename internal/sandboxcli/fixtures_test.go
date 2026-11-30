package sandboxcli

import (
	"bytes"
	"context"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/remotecommand"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/certrecord"
	"github.com/samueltorres/boxe/internal/sandboxbinding"
)

const (
	testNS    = "research"
	testClaim = "alice-coding"
	claimUID  = "claim-uid-1"
	sbxName   = "coding-x7k2"
	sbxUID    = "sbx-uid-1"
	podUID    = "pod-uid-1"
	testNode  = "boxe-worker"
	testTD    = "boxe.local"
)

var testNow = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

func toU(t *testing.T, obj any, apiVersion, kind string) *unstructured.Unstructured {
	t.Helper()
	m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(obj)
	if err != nil {
		t.Fatal(err)
	}
	u := &unstructured.Unstructured{Object: m}
	u.SetAPIVersion(apiVersion)
	u.SetKind(kind)
	return u
}

func uobj(apiVersion, kind, ns, name, uid string, spec map[string]any) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{"apiVersion": apiVersion, "kind": kind,
		"metadata": map[string]any{"name": name, "namespace": ns}}}
	if uid != "" {
		u.SetUID(types.UID(uid))
	}
	if spec != nil {
		u.Object["spec"] = spec
	}
	return u
}

const extV = "extensions.agents.x-k8s.io/v1beta1"

func templateObj(name string, labels map[string]string, ports ...int32) *unstructured.Unstructured {
	var cp []any
	for _, p := range ports {
		cp = append(cp, map[string]any{"containerPort": int64(p)})
	}
	l := map[string]any{}
	for k, v := range labels {
		l[k] = v
	}
	c := map[string]any{"name": "main", "image": "python"}
	if cp != nil {
		c["ports"] = cp
	}
	return uobj(extV, "SandboxTemplate", testNS, name, "", map[string]any{"podTemplate": map[string]any{
		"metadata": map[string]any{"labels": l},
		"spec":     map[string]any{"containers": []any{c}},
	}})
}

func poolObj(name, template string) *unstructured.Unstructured {
	return uobj(extV, "SandboxWarmPool", testNS, name, "", map[string]any{"sandboxTemplateRef": map[string]any{"name": template}})
}

func claimObj(name, uid, pool string) *unstructured.Unstructured {
	u := uobj(extV, "SandboxClaim", testNS, name, uid, map[string]any{"warmPoolRef": map[string]any{"name": pool}})
	u.SetAnnotations(map[string]string{annotationCreator: "alice"})
	return u
}

func sandboxObj() *unstructured.Unstructured {
	u := uobj("agents.x-k8s.io/v1beta1", "Sandbox", testNS, sbxName, sbxUID, map[string]any{})
	u.SetOwnerReferences([]metav1.OwnerReference{{APIVersion: extV, Kind: "SandboxClaim", Name: testClaim, UID: claimUID}})
	return u
}

func coding() map[string]string { return map[string]string{"boxe.dev/profile": "coding"} }

// classObj is SandboxClass name: label boxe.dev/profile: profile, port
// 8080, image python:3.13-alpine or anything under ghcr.io/acme/, 1 CPU and
// 256Mi by default and at most 1Gi, env MODE fixed; Accepted.
func classObj(name, profile string) *unstructured.Unstructured {
	q := v1alpha1.Quantity("1Gi")
	c := &v1alpha1.SandboxClass{ObjectMeta: metav1.ObjectMeta{Name: name, Generation: 1},
		Spec: v1alpha1.SandboxClassSpec{RuntimeClassName: "kata-qemu",
			Image:     v1alpha1.ClassImage{Default: "python:3.13-alpine", Allowed: []v1alpha1.ImagePattern{"ghcr.io/acme/"}},
			Resources: v1alpha1.ClassResources{Default: v1alpha1.Resources{CPU: "1", Memory: "256Mi"}, Max: &v1alpha1.ResourcesMax{Memory: &q}},
			Labels:    map[string]v1alpha1.LabelValue{"boxe.dev/profile": v1alpha1.LabelValue(profile)},
			Ports:     []v1alpha1.Port{8080},
			Env:       []v1alpha1.EnvVar{{Name: "MODE", Value: "agent"}}},
		Status: v1alpha1.SandboxClassStatus{ObservedGeneration: 1, Conditions: []metav1.Condition{{Type: v1alpha1.ConditionAccepted,
			Status: metav1.ConditionTrue, Reason: v1alpha1.ReasonAccepted, ObservedGeneration: 1, LastTransitionTime: metav1.NewTime(testNow)}}}}
	m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(c)
	if err != nil {
		panic(err)
	}
	u := &unstructured.Unstructured{Object: m}
	u.SetAPIVersion(v1alpha1.GroupVersion.String())
	u.SetKind("SandboxClass")
	return u
}

// boundPodObj is the claim's pod in binding state Claimed.
func boundPodObj(ports ...int32) *corev1.Pod {
	yes := true
	var cp []corev1.ContainerPort
	for _, p := range ports {
		cp = append(cp, corev1.ContainerPort{ContainerPort: p})
	}
	l := coding()
	l[sandboxbinding.LabelClaimUID] = claimUID
	l["app"] = "x"
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: testNS, Name: sbxName, UID: podUID, Labels: l,
			Annotations: map[string]string{sandboxbinding.AnnotationClaimName: testClaim, annotationCreator: "alice"},
			OwnerReferences: []metav1.OwnerReference{{APIVersion: "agents.x-k8s.io/v1beta1", Kind: "Sandbox",
				Name: sbxName, UID: sbxUID, Controller: &yes}},
		},
		Spec:   corev1.PodSpec{NodeName: testNode, Containers: []corev1.Container{{Name: "main", Ports: cp}, {Name: "side"}}},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.0.0.5"},
	}
}

func certEvent(serial string, notAfter time.Time) *corev1.Event {
	e := certrecord.Event(certrecord.Issued{Namespace: testNS, PodName: sbxName, PodUID: podUID, NodeName: testNode,
		SPIFFEID: "spiffe://" + testTD + "/ns/" + testNS + "/sandbox/" + testClaim, Serial: serial, NotAfter: notAfter},
		notAfter.Add(-time.Hour))
	return &corev1.Event{ObjectMeta: e.ObjectMeta, EventTime: e.EventTime, ReportingController: e.ReportingController,
		ReportingInstance: e.ReportingInstance, Action: e.Action, Reason: e.Reason, Type: e.Type,
		InvolvedObject: e.Regarding, Message: e.Note}
}

func egressPol(name string, sel map[string]string, accepted *metav1.Condition) *v1alpha1.EgressPolicy {
	p := &v1alpha1.EgressPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: testNS, Name: name, Generation: 1},
		Spec: v1alpha1.EgressPolicySpec{SandboxSelector: metav1.LabelSelector{MatchLabels: sel},
			Rules: []v1alpha1.EgressRule{{HTTPS: &v1alpha1.HTTPSRule{Hosts: []v1alpha1.HostPattern{"example.com"}}}}},
	}
	if accepted != nil {
		p.Status.ObservedGeneration = accepted.ObservedGeneration
		p.Status.Conditions = []metav1.Condition{*accepted}
	}
	return p
}

func acceptedCond(status metav1.ConditionStatus, reason, msg string, gen int64) *metav1.Condition {
	return &metav1.Condition{Type: v1alpha1.ConditionAccepted, Status: status, Reason: reason, Message: msg, ObservedGeneration: gen,
		LastTransitionTime: metav1.NewTime(testNow)}
}

func ingressPol(name string, sel map[string]string, ports ...v1alpha1.Port) *v1alpha1.IngressPolicy {
	return &v1alpha1.IngressPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: testNS, Name: name, Generation: 1},
		Spec: v1alpha1.IngressPolicySpec{SandboxSelector: v1alpha1.SandboxLabelSelector{MatchLabels: sel},
			Rules: []v1alpha1.IngressRule{{Ports: ports, From: []v1alpha1.CallerSelector{{Creator: &v1alpha1.CreatorSelector{}}}}}},
	}
}

// world is a fake cluster.
type world struct {
	t     *testing.T
	kube  *kubefake.Clientset
	dyn   *dynamicfake.FakeDynamicClient
	exec  *fakeExec
	calls int
}

type fakeExec struct {
	mu   sync.Mutex
	runs []execRun
	err  error
	out  string
}

type execRun struct {
	ns, pod, container string
	command            []string
	stdin, tty         bool
}

func (f *fakeExec) Exec(_ context.Context, ns, pod, container string, command []string, s Streams) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.runs = append(f.runs, execRun{ns, pod, container, command, s.Stdin != nil, s.TTY})
	if f.out != "" && s.Stdout != nil {
		_, _ = s.Stdout.Write([]byte(f.out))
	}
	return f.err
}

type worldOpts struct {
	dyn  []runtime.Object
	kube []runtime.Object
	// settings is the published boxe-install ConfigMap's data; nil means
	// the test install's (testTD, sandboxes.internal); noSettings leaves
	// the ConfigMap out.
	settings   map[string]string
	noSettings bool
}

func settingsCM(data map[string]string) *corev1.ConfigMap {
	if data == nil {
		data = map[string]string{"trustDomain": testTD, "ingressDomain": "sandboxes.internal", "ingressAudience": "boxe-ingress", "sandboxRuntimeClasses": "kata-qemu", "credentialProviders": "[]", "sandboxInitImage": "boxe/sandbox-base:dev"}
	}
	return &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "boxe-system", Name: "boxe-install"}, Data: data}
}

func newWorld(t *testing.T, o worldOpts) *world {
	t.Helper()
	w := &world{t: t, exec: &fakeExec{}}
	kube := o.kube
	if !o.noSettings {
		kube = append(append([]runtime.Object(nil), kube...), settingsCM(o.settings))
	}
	w.kube = kubefake.NewClientset(kube...)
	// The fake tracker would file a preset Sandbox under the guessed
	// resource "sandboxs"; create it under its real one.
	// So would a boxe Sandbox, of the same kind in another group.
	var preset, sandboxes []runtime.Object
	for _, obj := range o.dyn {
		if u, ok := obj.(*unstructured.Unstructured); ok && u.GetKind() == "Sandbox" {
			sandboxes = append(sandboxes, u)
			continue
		}
		preset = append(preset, obj)
	}
	w.dyn = dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), ListKinds, preset...)
	for _, obj := range sandboxes {
		u := obj.(*unstructured.Unstructured)
		gvr := sandboxGVR
		if u.GetAPIVersion() == v1alpha1.GroupVersion.String() {
			gvr = BoxeSandboxGVR
		}
		if _, err := w.dyn.Resource(gvr).Namespace(u.GetNamespace()).Create(context.Background(), u, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	return w
}

// standard is a healthy world: template, pool, claim bound to a running
// pod with a current certificate record, an Accepted EgressPolicy and a
// valid IngressPolicy opening the declared port.
func standard(t *testing.T) worldOpts {
	return worldOpts{
		dyn: []runtime.Object{
			templateObj("coding", coding(), 8080),
			poolObj("coding", "coding"),
			classObj("coding", "coding"),
			claimObj(testClaim, claimUID, "coding"),
			sandboxObj(),
			toU(t, egressPol("coding", coding(), acceptedCond(metav1.ConditionTrue, v1alpha1.ReasonAccepted, "", 1)), v1alpha1.GroupVersion.String(), "EgressPolicy"),
			toU(t, ingressPol("coding-agent", coding(), 8080), v1alpha1.GroupVersion.String(), "IngressPolicy"),
		},
		kube: []runtime.Object{boundPodObj(8080), certEvent("ab12", testNow.Add(30*time.Minute))},
	}
}

func (w *world) env(stdin string) (Env, *bytes.Buffer, *bytes.Buffer) {
	var out, errOut bytes.Buffer
	return Env{
		Stdin: strings.NewReader(stdin), Stdout: &out, Stderr: &errOut,
		NewClients: func(Conn) (*Clients, error) {
			w.calls++
			return &Clients{Kube: w.kube, Dynamic: w.dyn, Exec: w.exec, Namespace: testNS}, nil
		},
		Now:          func() time.Time { return testNow },
		PollInterval: 5 * time.Millisecond,
		Terminal:     noTerminal{},
	}, &out, &errOut
}

type noTerminal struct{}

func (noTerminal) IsTerminal(io.Reader) bool                  { return false }
func (noTerminal) MakeRaw(io.Reader) (func(), error)          { return func() {}, nil }
func (noTerminal) Size(io.Reader) *remotecommand.TerminalSize { return nil }

func (w *world) run(stdin string, args ...string) (int, string, string) {
	w.t.Helper()
	env, out, errOut := w.env(stdin)
	code := Run(args, env)
	return code, out.String(), errOut.String()
}

// addEgress adds or replaces an EgressPolicy.
func (w *world) setEgress(p *v1alpha1.EgressPolicy) {
	w.t.Helper()
	u := toU(w.t, p, v1alpha1.GroupVersion.String(), "EgressPolicy")
	r := w.dyn.Resource(egressGVR).Namespace(p.Namespace)
	if _, err := r.Update(context.Background(), u, metav1.UpdateOptions{}); err != nil {
		if _, err := r.Create(context.Background(), u, metav1.CreateOptions{}); err != nil {
			w.t.Fatal(err)
		}
	}
}

func (w *world) deleteAll(gvrName string) {
	w.t.Helper()
	for gvr := range ListKinds {
		if gvr.Resource != gvrName {
			continue
		}
		l, _ := w.dyn.Resource(gvr).Namespace(testNS).List(context.Background(), metav1.ListOptions{})
		for _, i := range l.Items {
			_ = w.dyn.Resource(gvr).Namespace(testNS).Delete(context.Background(), i.GetName(), metav1.DeleteOptions{})
		}
	}
}

var _ clienttesting.Action

// boxeObj is a boxe Sandbox named testClaim with status st.
func boxeObj(t *testing.T, st v1alpha1.SandboxStatus) *unstructured.Unstructured {
	t.Helper()
	sb := &v1alpha1.Sandbox{ObjectMeta: metav1.ObjectMeta{Namespace: testNS, Name: testClaim, UID: "boxe-uid-1",
		Annotations: map[string]string{annotationCreator: "alice"}},
		Spec: v1alpha1.SandboxSpec{ClassName: "coding"}, Status: st}
	return toU(t, sb, v1alpha1.GroupVersion.String(), "Sandbox")
}

// readyStatus is the status boxe-controller writes for the standard
// world's claim.
func readyStatus(t *testing.T) v1alpha1.SandboxStatus {
	t.Helper()
	w := newWorld(t, standard(t))
	s, err := ClaimSummary(context.Background(), &Clients{Kube: w.kube, Dynamic: w.dyn}, testNS, testClaim, testTD, "sandboxes.internal", testNow)
	if err != nil {
		t.Fatal(err)
	}
	st := StatusFromSummary(s)
	st.Phase, st.ClaimUID = v1alpha1.SandboxReady, claimUID
	st.Conditions = []metav1.Condition{
		{Type: v1alpha1.ConditionClaimed, Status: metav1.ConditionTrue, Reason: v1alpha1.ReasonClaimed, LastTransitionTime: metav1.NewTime(testNow)},
		{Type: v1alpha1.ConditionReady, Status: metav1.ConditionTrue, Reason: v1alpha1.ReasonReady, LastTransitionTime: metav1.NewTime(testNow)},
	}
	return st
}
