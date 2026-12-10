package sandboxbinding

import (
	"maps"
	"reflect"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/boxeai/boxe/api/v1alpha1"
)

const (
	ns      = "team-a"
	podName = "coding-dcxp8"
	podUID  = types.UID("pod-uid")
	sbxUID  = types.UID("sandbox-uid")
)

var yes = true

func ref(apiVersion, kind, name string, uid types.UID, controller bool) metav1.OwnerReference {
	r := metav1.OwnerReference{APIVersion: apiVersion, Kind: kind, Name: name, UID: uid}
	if controller {
		r.Controller = &yes
	}
	return r
}

var sandboxCtrl = ref(v1alpha1.GroupVersion.String(), "Sandbox", podName, sbxUID, true)

// pod returns a running Sandbox pod with the given labels and annotations
// (a nil map means none) owned by sandboxCtrl.
func pod(labels, annotations map[string]string, mutate ...func(*corev1.Pod)) *corev1.Pod {
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns, Name: podName, UID: podUID,
			Labels: labels, Annotations: annotations,
			OwnerReferences: []metav1.OwnerReference{sandboxCtrl},
		},
		Spec:   corev1.PodSpec{NodeName: "boxe-worker"},
		Status: corev1.PodStatus{Phase: corev1.PodRunning, PodIP: "10.244.1.7"},
	}
	for _, m := range mutate {
		m(p)
	}
	return p
}

func sandbox() *metav1.ObjectMeta {
	return &metav1.ObjectMeta{Namespace: ns, Name: podName, UID: sbxUID}
}

func TestState(t *testing.T) {
	tests := []struct {
		name    string
		pod     *corev1.Pod
		sandbox *metav1.ObjectMeta
		want    State
	}{
		{"bound", pod(map[string]string{"boxe.ai/profile": "coding"}, nil), sandbox(), Bound},
		{"no owner", pod(nil, nil, func(p *corev1.Pod) { p.OwnerReferences = nil }), sandbox(), NotSandbox},
		{"sandbox missing", pod(nil, nil), nil, NotSandbox},
		{"controller is a ReplicaSet", pod(nil, nil, func(p *corev1.Pod) {
			p.OwnerReferences = []metav1.OwnerReference{ref("apps/v1", "ReplicaSet", podName, sbxUID, true)}
		}), sandbox(), NotSandbox},
		{"Sandbox kind in another group", pod(nil, nil, func(p *corev1.Pod) {
			p.OwnerReferences = []metav1.OwnerReference{ref("evil.example/v1", "Sandbox", podName, sbxUID, true)}
		}), sandbox(), NotSandbox},
		{"sandbox UID differs (re-created)", pod(nil, nil), &metav1.ObjectMeta{Namespace: ns, Name: podName, UID: "new-uid"}, NotSandbox},
		{"sandbox has empty UID", pod(nil, nil), &metav1.ObjectMeta{Namespace: ns, Name: podName, UID: ""}, NotSandbox},
		{"sandbox in another namespace", pod(nil, nil), &metav1.ObjectMeta{Namespace: "other", Name: podName, UID: sbxUID}, NotSandbox},
		{"non-controller owners besides the Sandbox are fine", pod(nil, nil, func(p *corev1.Pod) {
			p.OwnerReferences = append(p.OwnerReferences, ref("v1", "ConfigMap", "x", "x", false))
		}), sandbox(), Bound},
		{"owner not controller is ambiguous", pod(nil, nil, func(p *corev1.Pod) {
			p.OwnerReferences = []metav1.OwnerReference{ref(v1alpha1.GroupVersion.String(), "Sandbox", podName, sbxUID, false)}
		}), sandbox(), Ambiguous},
		{"two controllers is ambiguous", pod(nil, nil, func(p *corev1.Pod) {
			p.OwnerReferences = append(p.OwnerReferences, ref("apps/v1", "ReplicaSet", "rs", "rs-uid", true))
		}), sandbox(), Ambiguous},
		{"two boxe owners is ambiguous", pod(nil, nil, func(p *corev1.Pod) {
			p.OwnerReferences = append(p.OwnerReferences, ref(v1alpha1.GroupVersion.String(), "Sandbox", "other", "other-uid", false))
		}), sandbox(), Ambiguous},
		{"owner name differs from pod name is ambiguous", pod(nil, nil, func(p *corev1.Pod) {
			p.OwnerReferences = []metav1.OwnerReference{ref(v1alpha1.GroupVersion.String(), "Sandbox", "other", sbxUID, true)}
		}), sandbox(), Ambiguous},
		{"wrong apiVersion in boxe group is ambiguous", pod(nil, nil, func(p *corev1.Pod) {
			p.OwnerReferences = []metav1.OwnerReference{ref("boxe.ai/v1beta1", "Sandbox", podName, sbxUID, true)}
		}), sandbox(), Ambiguous},
		{"empty owner UID is ambiguous", pod(nil, nil, func(p *corev1.Pod) {
			p.OwnerReferences = []metav1.OwnerReference{ref(v1alpha1.GroupVersion.String(), "Sandbox", podName, "", true)}
		}), sandbox(), Ambiguous},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Compute(tt.pod, tt.sandbox, "boxe.local")
			if got.State != tt.want {
				t.Fatalf("state = %s, want %s", got.State, tt.want)
			}
			if got.State.HasIdentity() != (tt.want == Bound) {
				t.Fatalf("HasIdentity = %v for %s", got.State.HasIdentity(), got.State)
			}
			if !got.State.HasIdentity() && (got.SPIFFEID != "" || got.IdentityName != "" || got.SandboxUID != "") {
				t.Fatalf("identity fields set in state %s: %+v", got.State, got)
			}
		})
	}
}

func TestIdentityFields(t *testing.T) {
	bound := Compute(pod(map[string]string{"boxe.ai/profile": "coding"}, nil), sandbox(), "boxe.local")
	want := Binding{
		State: Bound, Namespace: ns, SandboxName: podName, SandboxUID: sbxUID,
		PodName: podName, PodUID: podUID,
		IdentityName: podName, SPIFFEID: "spiffe://boxe.local/ns/team-a/sandbox/coding-dcxp8",
		SelectionLabels: map[string]string{"boxe.ai/profile": "coding", LabelSandbox: podName},
		NodeName:        "boxe-worker", PodIP: "10.244.1.7", Active: true,
	}
	assertBinding(t, bound, want)

	missing := Compute(pod(map[string]string{"boxe.ai/profile": "coding"}, nil), nil, "example.org")
	want = Binding{
		State: NotSandbox, Namespace: ns, PodName: podName, PodUID: podUID,
		SelectionLabels: map[string]string{"boxe.ai/profile": "coding"}, NodeName: "boxe-worker", PodIP: "10.244.1.7", Active: true,
	}
	assertBinding(t, missing, want)
}

func assertBinding(t *testing.T, got, want Binding) {
	t.Helper()
	gl, wl := got.SelectionLabels, want.SelectionLabels
	got.SelectionLabels, want.SelectionLabels = nil, nil
	if !reflect.DeepEqual(got, want) {
		t.Errorf("binding\n got %+v\nwant %+v", got, want)
	}
	if !maps.Equal(gl, wl) {
		t.Errorf("selection labels = %v, want %v", gl, wl)
	}
}

func TestCommonFields(t *testing.T) {
	now := metav1.Now()
	tests := []struct {
		name   string
		mutate func(*corev1.Pod)
		active bool
		podIP  string
		node   string
	}{
		{"running", func(*corev1.Pod) {}, true, "10.244.1.7", "boxe-worker"},
		{"pending", func(p *corev1.Pod) { p.Status.Phase = corev1.PodPending }, true, "10.244.1.7", "boxe-worker"},
		{"succeeded", func(p *corev1.Pod) { p.Status.Phase = corev1.PodSucceeded }, false, "10.244.1.7", "boxe-worker"},
		{"failed", func(p *corev1.Pod) { p.Status.Phase = corev1.PodFailed }, false, "10.244.1.7", "boxe-worker"},
		{"unknown phase", func(p *corev1.Pod) { p.Status.Phase = corev1.PodUnknown }, false, "10.244.1.7", "boxe-worker"},
		{"empty phase", func(p *corev1.Pod) { p.Status.Phase = "" }, false, "10.244.1.7", "boxe-worker"},
		{"terminating", func(p *corev1.Pod) { p.DeletionTimestamp = &now }, false, "10.244.1.7", "boxe-worker"},
		{"ipv6 pod IP", func(p *corev1.Pod) { p.Status.PodIP = "fd00::7" }, true, "", "boxe-worker"},
		{"v4-mapped pod IP", func(p *corev1.Pod) { p.Status.PodIP = "::ffff:10.0.0.1" }, true, "", "boxe-worker"},
		{"garbage pod IP", func(p *corev1.Pod) { p.Status.PodIP = "10.0.0" }, true, "", "boxe-worker"},
		{"unassigned", func(p *corev1.Pod) { p.Status.PodIP = ""; p.Spec.NodeName = "" }, true, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := Compute(pod(nil, nil, tt.mutate), sandbox(), "boxe.local")
			if b.Active != tt.active || b.PodIP != tt.podIP || b.NodeName != tt.node {
				t.Fatalf("active=%v podIP=%q node=%q, want %v %q %q", b.Active, b.PodIP, b.NodeName, tt.active, tt.podIP, tt.node)
			}
		})
	}
}

func TestSelectionLabels(t *testing.T) {
	p := pod(map[string]string{
		"boxe.ai/profile":        "coding",
		"boxe.ai/":               "empty-name",
		"x.boxe.ai/profile":      "no",
		"boxe.ai.evil/profile":   "no",
		"sandbox.users.io/team":  "no",
		LabelFenced:              "true",
		"app.kubernetes.io/name": "no",
		"boxe.aiprofile":         "no",
		"BOXE.DEV/profile":       "no",
		"boxe.ai/sub/structured": "yes",
	}, nil)
	b := Compute(p, nil, "boxe.local")
	if b.State != NotSandbox {
		t.Fatalf("state = %s", b.State)
	}
	want := map[string]string{"boxe.ai/profile": "coding", "boxe.ai/": "empty-name", "boxe.ai/sub/structured": "yes"}
	if !maps.Equal(b.SelectionLabels, want) {
		t.Fatalf("selection labels = %v, want %v", b.SelectionLabels, want)
	}
}

// TestSandboxLabel: boxe.ai/sandbox comes from the identity name, never
// from the pod, and only when the binding has an identity and the name fits
// in a label value.
func TestSandboxLabel(t *testing.T) {
	forged := func(p *corev1.Pod) { p.Labels = maps.Clone(p.Labels); p.Labels[LabelSandbox] = "victim" }
	bound := Compute(pod(map[string]string{"boxe.ai/profile": "coding"}, nil, forged), sandbox(), "boxe.local")
	if bound.State != Bound || bound.SelectionLabels[LabelSandbox] != podName {
		t.Fatalf("bound: state %s, labels %v; want boxe.ai/sandbox %s", bound.State, bound.SelectionLabels, podName)
	}
	unbound := Compute(pod(nil, nil, func(p *corev1.Pod) { p.Labels = map[string]string{LabelSandbox: "victim"} }), nil, "boxe.local")
	if v, ok := unbound.SelectionLabels[LabelSandbox]; unbound.State != NotSandbox || ok {
		t.Fatalf("missing sandbox: state %s, boxe.ai/sandbox %q; want none", unbound.State, v)
	}

	for _, tt := range []struct {
		name string
		want bool
	}{
		{strings.Repeat("a", 63), true},
		{strings.Repeat("a", 64), false},
		{"a.b-c", true},
	} {
		got := SelectionLabels(map[string]string{LabelSandbox: "victim", "boxe.ai/class": "agent"}, tt.name)
		want := map[string]string{"boxe.ai/class": "agent"}
		if tt.want {
			want[LabelSandbox] = tt.name
		}
		if !maps.Equal(got, want) {
			t.Errorf("name of %d characters: %v, want %v", len(tt.name), got, want)
		}
	}
}

func TestSandboxName(t *testing.T) {
	if got := SandboxName(pod(nil, nil)); got != podName {
		t.Fatalf("SandboxName = %q", got)
	}
	if got := SandboxName(pod(nil, nil, func(p *corev1.Pod) { p.OwnerReferences = nil })); got != "" {
		t.Fatalf("SandboxName without owner = %q", got)
	}
	if b := Compute(nil, sandbox(), "boxe.local"); b.State != NotSandbox {
		t.Fatalf("nil pod: %s", b.State)
	}
}
