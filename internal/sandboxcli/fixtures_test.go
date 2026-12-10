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
	dynamicfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"
	"k8s.io/client-go/tools/remotecommand"

	"github.com/boxeai/boxe/api/v1alpha1"
)

const (
	testNS    = "research"
	testClaim = "alice-coding"
	sbxName   = testClaim
	sbxUID    = "boxe-uid-1"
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

func coding() map[string]string { return map[string]string{"boxe.ai/profile": "coding"} }

// classObj is SandboxClass name: label boxe.ai/profile: profile, image python:3.13-alpine or anything under ghcr.io/acme/, 1 CPU and
// 256Mi by default and at most 1Gi, env MODE fixed; Accepted.
func classObj(name, profile string) *unstructured.Unstructured {
	q := v1alpha1.Quantity("1Gi")
	c := &v1alpha1.SandboxClass{ObjectMeta: metav1.ObjectMeta{Name: name, Generation: 1},
		Spec: v1alpha1.SandboxClassSpec{
			Image:     v1alpha1.ClassImage{Default: "python:3.13-alpine", Allowed: []v1alpha1.ImagePattern{"ghcr.io/acme/"}},
			Resources: v1alpha1.ClassResources{Default: v1alpha1.Resources{CPU: "1", Memory: "256Mi"}, Max: &v1alpha1.ResourcesMax{Memory: &q}},
			Labels:    map[string]v1alpha1.LabelValue{"boxe.ai/profile": v1alpha1.LabelValue(profile)},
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

// boundPodObj is the Sandbox's pod in binding state Bound.
func boundPodObj() *corev1.Pod {
	yes := true
	l := coding()
	l["app"] = "x"
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: testNS, Name: testClaim, UID: podUID, Labels: l,
			OwnerReferences: []metav1.OwnerReference{{APIVersion: v1alpha1.GroupVersion.String(), Kind: "Sandbox",
				Name: testClaim, UID: sbxUID, Controller: &yes}},
		},
		Spec: corev1.PodSpec{NodeName: testNode, Containers: []corev1.Container{{Name: "main"}, {Name: "side"}}},
		Status: corev1.PodStatus{
			Phase: corev1.PodRunning, PodIP: "10.0.0.5",
			Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: corev1.ConditionTrue}},
		},
	}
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
	fn   func(context.Context, string, string, string, []string, Streams) error
}

type execRun struct {
	ns, pod, container string
	command            []string
	stdin, tty         bool
}

func (f *fakeExec) Exec(ctx context.Context, ns, pod, container string, command []string, s Streams) error {
	f.mu.Lock()
	f.runs = append(f.runs, execRun{ns, pod, container, command, s.Stdin != nil, s.TTY})
	fn := f.fn
	out := f.out
	err := f.err
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, ns, pod, container, command, s)
	}
	if out != "" && s.Stdout != nil {
		_, _ = s.Stdout.Write([]byte(out))
	}
	return err
}

type worldOpts struct {
	dyn  []runtime.Object
	kube []runtime.Object
}

func newWorld(t *testing.T, o worldOpts) *world {
	t.Helper()
	w := &world{t: t, exec: &fakeExec{}}
	w.kube = kubefake.NewClientset(o.kube...)
	var sandboxes []*unstructured.Unstructured
	var objs []runtime.Object
	for _, obj := range o.dyn {
		if u, ok := obj.(*unstructured.Unstructured); ok && u.GetKind() == "Sandbox" {
			sandboxes = append(sandboxes, u)
			continue
		}
		objs = append(objs, obj)
	}
	w.dyn = dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), ListKinds, objs...)
	for _, u := range sandboxes {
		if _, err := w.dyn.Resource(BoxeSandboxGVR).Namespace(u.GetNamespace()).Create(context.Background(), u, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	return w
}

// standard is a healthy world: SandboxClass, bound Pod, and an Accepted EgressPolicy.
func standard(t *testing.T) worldOpts {
	return worldOpts{
		dyn: []runtime.Object{
			classObj("coding", "coding"),
			toU(t, egressPol("coding", coding(), acceptedCond(metav1.ConditionTrue, v1alpha1.ReasonAccepted, "", 1)), v1alpha1.GroupVersion.String(), "EgressPolicy"),
		},
		kube: []runtime.Object{boundPodObj()},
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

var _ clienttesting.Action

// boxeObj is a boxe Sandbox named testClaim with status st.
func boxeObj(t *testing.T, st v1alpha1.SandboxStatus) *unstructured.Unstructured {
	t.Helper()
	sb := &v1alpha1.Sandbox{ObjectMeta: metav1.ObjectMeta{Namespace: testNS, Name: testClaim, UID: "boxe-uid-1"},
		Spec: v1alpha1.SandboxSpec{ClassName: "coding"}, Status: st}
	return toU(t, sb, v1alpha1.GroupVersion.String(), "Sandbox")
}

// readyStatus is the status boxe-controller writes for a bound Sandbox.
func readyStatus(t *testing.T) v1alpha1.SandboxStatus {
	t.Helper()
	w := newWorld(t, standard(t))
	sb := &v1alpha1.Sandbox{ObjectMeta: metav1.ObjectMeta{Namespace: testNS, Name: testClaim, UID: sbxUID}, Spec: v1alpha1.SandboxSpec{ClassName: "coding"}}
	s := SandboxSummary(context.Background(), &Clients{Kube: w.kube, Dynamic: w.dyn}, sb, boundPodObj(), testTD)
	st := StatusFromSummary(s)
	st.Phase = v1alpha1.SandboxReady
	st.Conditions = []metav1.Condition{
		{Type: v1alpha1.ConditionPodCreated, Status: metav1.ConditionTrue, Reason: v1alpha1.ReasonPodCreated, LastTransitionTime: metav1.NewTime(testNow)},
		{Type: v1alpha1.ConditionReady, Status: metav1.ConditionTrue, Reason: v1alpha1.ReasonReady, LastTransitionTime: metav1.NewTime(testNow)},
	}
	return st
}
