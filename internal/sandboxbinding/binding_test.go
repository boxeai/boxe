package sandboxbinding

import (
	"maps"
	"reflect"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

const (
	ns       = "team-a"
	podName  = "coding-dcxp8"
	podUID   = types.UID("pod-uid")
	sbxUID   = types.UID("sandbox-uid")
	claimUID = types.UID("claim-uid")
	poolUID  = types.UID("pool-uid")
)

var yes = true

func ref(apiVersion, kind, name string, uid types.UID, controller bool) metav1.OwnerReference {
	r := metav1.OwnerReference{APIVersion: apiVersion, Kind: kind, Name: name, UID: uid}
	if controller {
		r.Controller = &yes
	}
	return r
}

var (
	sandboxCtrl = ref("agents.x-k8s.io/v1beta1", "Sandbox", podName, sbxUID, true)
	claimRef    = ref("extensions.agents.x-k8s.io/v1beta1", "SandboxClaim", "alice-1", claimUID, true)
	poolRef     = ref("extensions.agents.x-k8s.io/v1beta1", "SandboxWarmPool", "coding", poolUID, true)
)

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

func sandbox(owners ...metav1.OwnerReference) *metav1.ObjectMeta {
	return &metav1.ObjectMeta{Namespace: ns, Name: podName, UID: sbxUID, OwnerReferences: owners}
}

var (
	claimedLabels = map[string]string{LabelClaimUID: string(claimUID), "boxe.dev/profile": "coding"}
	claimedAnns   = map[string]string{AnnotationClaimName: "alice-1"}
	warmLabels    = map[string]string{LabelWarmPoolSandbox: "abc", "boxe.dev/profile": "coding"}
)

func TestState(t *testing.T) {
	tests := []struct {
		name    string
		pod     *corev1.Pod
		sandbox *metav1.ObjectMeta
		want    State
	}{
		// Step 1: owning Sandbox.
		{"no owner", pod(nil, nil, func(p *corev1.Pod) { p.OwnerReferences = nil }), sandbox(), NotSandbox},
		{"sandbox missing", pod(nil, nil), nil, NotSandbox},
		{"owner not controller", pod(nil, nil, func(p *corev1.Pod) {
			p.OwnerReferences = []metav1.OwnerReference{ref("agents.x-k8s.io/v1beta1", "Sandbox", podName, sbxUID, false)}
		}), sandbox(), NotSandbox},
		{"two controllers", pod(nil, nil, func(p *corev1.Pod) {
			p.OwnerReferences = append(p.OwnerReferences, ref("apps/v1", "ReplicaSet", "rs", "rs-uid", true))
		}), sandbox(), NotSandbox},
		{"controller is a ReplicaSet", pod(nil, nil, func(p *corev1.Pod) {
			p.OwnerReferences = []metav1.OwnerReference{ref("apps/v1", "ReplicaSet", podName, sbxUID, true)}
		}), sandbox(), NotSandbox},
		{"Sandbox kind in another group", pod(nil, nil, func(p *corev1.Pod) {
			p.OwnerReferences = []metav1.OwnerReference{ref("evil.example/v1", "Sandbox", podName, sbxUID, true)}
		}), sandbox(), NotSandbox},
		{"owner name differs from pod name", pod(nil, nil, func(p *corev1.Pod) {
			p.OwnerReferences = []metav1.OwnerReference{ref("agents.x-k8s.io/v1beta1", "Sandbox", "other", sbxUID, true)}
		}), sandbox(), NotSandbox},
		{"sandbox UID differs (re-created)", pod(nil, nil), &metav1.ObjectMeta{Namespace: ns, Name: podName, UID: "new-uid"}, NotSandbox},
		{"sandbox in another namespace", pod(nil, nil), &metav1.ObjectMeta{Namespace: "other", Name: podName, UID: sbxUID}, NotSandbox},
		{"any version of the group", pod(nil, nil, func(p *corev1.Pod) {
			p.OwnerReferences = []metav1.OwnerReference{ref("agents.x-k8s.io/v1alpha1", "Sandbox", podName, sbxUID, true)}
		}), sandbox(), Direct},
		{"non-controller owners besides the Sandbox are fine", pod(nil, nil, func(p *corev1.Pod) {
			p.OwnerReferences = append(p.OwnerReferences, ref("v1", "ConfigMap", "x", "x", false))
		}), sandbox(), Direct},

		// Step 4: direct.
		{"direct", pod(map[string]string{"app": "x"}, nil), sandbox(), Direct},
		{"direct with claim-uid label", pod(map[string]string{LabelClaimUID: "u"}, nil), sandbox(), Ambiguous},
		{"direct with claim-name annotation", pod(nil, map[string]string{AnnotationClaimName: "n"}), sandbox(), Ambiguous},
		{"direct with warm-pool label", pod(map[string]string{LabelWarmPoolSandbox: ""}, nil), sandbox(), Ambiguous},
		{"owner of another kind in extensions group is ignored", pod(nil, nil), sandbox(
			ref("extensions.agents.x-k8s.io/v1beta1", "SandboxTemplate", "t", "t", false)), Direct},
		{"claim kind in another group is ignored", pod(nil, nil), sandbox(
			ref("evil.example/v1", "SandboxClaim", "c", "c", true)), Direct},

		// Step 2: warm pool.
		{"warm pool", pod(warmLabels, nil), sandbox(poolRef), Unclaimed},
		{"warm pool without the warm label", pod(nil, nil), sandbox(poolRef), Unclaimed},
		{"warm pool with claim-uid", pod(map[string]string{LabelClaimUID: string(claimUID)}, nil), sandbox(poolRef), Ambiguous},
		{"warm pool with claim-name", pod(nil, claimedAnns), sandbox(poolRef), Ambiguous},
		{"warm pool owner not controller still counts", pod(nil, nil), sandbox(
			ref("extensions.agents.x-k8s.io/v1beta1", "SandboxWarmPool", "coding", poolUID, false)), Unclaimed},

		// Step 2: contradictions.
		{"claim and pool", pod(claimedLabels, claimedAnns), sandbox(claimRef, poolRef), Ambiguous},
		{"two claims", pod(claimedLabels, claimedAnns), sandbox(claimRef,
			ref("extensions.agents.x-k8s.io/v1beta1", "SandboxClaim", "bob", "bob-uid", false)), Ambiguous},
		{"two pools", pod(nil, nil), sandbox(poolRef,
			ref("extensions.agents.x-k8s.io/v1beta1", "SandboxWarmPool", "p2", "p2", false)), Ambiguous},

		// Step 3: claimed.
		{"claimed", pod(claimedLabels, claimedAnns), sandbox(claimRef), Claimed},
		{"adoption in progress: no claim-uid yet", pod(warmLabels, nil), sandbox(claimRef), Unclaimed},
		{"adoption in progress: claim-name but no claim-uid", pod(nil, claimedAnns), sandbox(claimRef), Unclaimed},
		{"claimed but warm label still present", pod(map[string]string{
			LabelClaimUID: string(claimUID), LabelWarmPoolSandbox: "abc"}, claimedAnns), sandbox(claimRef), Ambiguous},
		{"claim-uid of another claim", pod(map[string]string{LabelClaimUID: "other"}, claimedAnns), sandbox(claimRef), Ambiguous},
		{"claim-name of another claim", pod(claimedLabels, map[string]string{AnnotationClaimName: "bob"}), sandbox(claimRef), Ambiguous},
		{"claim-uid without claim-name", pod(claimedLabels, nil), sandbox(claimRef), Ambiguous},
		{"empty claim-uid label", pod(map[string]string{LabelClaimUID: ""}, claimedAnns), sandbox(claimRef), Ambiguous},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Compute(tt.pod, tt.sandbox, "boxe.local")
			if got.State != tt.want {
				t.Fatalf("state = %s, want %s", got.State, tt.want)
			}
			if got.State.HasIdentity() != (tt.want == Claimed || tt.want == Direct) {
				t.Fatalf("HasIdentity = %v for %s", got.State.HasIdentity(), got.State)
			}
			if !got.State.HasIdentity() && (got.SPIFFEID != "" || got.IdentityName != "" || got.SandboxUID != "") {
				t.Fatalf("identity fields set in state %s: %+v", got.State, got)
			}
		})
	}
}

func TestIdentityFields(t *testing.T) {
	claimed := Compute(pod(claimedLabels, claimedAnns), sandbox(claimRef), "boxe.local")
	want := Binding{
		State: Claimed, Namespace: ns, SandboxName: podName, SandboxUID: sbxUID,
		PodName: podName, PodUID: podUID, ClaimName: "alice-1", ClaimUID: claimUID,
		IdentityName: "alice-1", SPIFFEID: "spiffe://boxe.local/ns/team-a/sandbox/alice-1",
		SelectionLabels: map[string]string{"boxe.dev/profile": "coding", LabelSandbox: "alice-1"},
		NodeName:        "boxe-worker", PodIP: "10.244.1.7", Active: true,
	}
	assertBinding(t, claimed, want)

	direct := Compute(pod(nil, nil), sandbox(), "example.org")
	want = Binding{
		State: Direct, Namespace: ns, SandboxName: podName, SandboxUID: sbxUID,
		PodName: podName, PodUID: podUID, IdentityName: podName,
		SPIFFEID:        "spiffe://example.org/ns/team-a/direct/" + podName,
		SelectionLabels: map[string]string{LabelSandbox: podName}, NodeName: "boxe-worker", PodIP: "10.244.1.7", Active: true,
	}
	assertBinding(t, direct, want)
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
		"boxe.dev/profile":        "coding",
		"boxe.dev/":               "empty-name",
		"x.boxe.dev/profile":      "no",
		"boxe.dev.evil/profile":   "no",
		"sandbox.users.io/team":   "no",
		LabelWarmPoolSandbox:      "no",
		"app.kubernetes.io/name":  "no",
		"boxe.devprofile":         "no",
		"BOXE.DEV/profile":        "no",
		"boxe.dev/sub/structured": "yes",
	}, nil)
	// Selection labels are reported in every state, including Ambiguous.
	b := Compute(p, sandbox(), "boxe.local")
	if b.State != Ambiguous {
		t.Fatalf("state = %s", b.State)
	}
	want := map[string]string{"boxe.dev/profile": "coding", "boxe.dev/": "empty-name", "boxe.dev/sub/structured": "yes"}
	if !maps.Equal(b.SelectionLabels, want) {
		t.Fatalf("selection labels = %v, want %v", b.SelectionLabels, want)
	}
}

// TestSandboxLabel: boxe.dev/sandbox comes from the identity name, never
// from the pod, and only when the binding has an identity and the name fits
// in a label value.
func TestSandboxLabel(t *testing.T) {
	forged := func(p *corev1.Pod) { p.Labels = maps.Clone(p.Labels); p.Labels[LabelSandbox] = "victim" }
	claimed := Compute(pod(claimedLabels, claimedAnns, forged), sandbox(claimRef), "boxe.local")
	if claimed.State != Claimed || claimed.SelectionLabels[LabelSandbox] != "alice-1" {
		t.Fatalf("claimed: state %s, labels %v; want boxe.dev/sandbox alice-1", claimed.State, claimed.SelectionLabels)
	}
	direct := Compute(pod(nil, nil, func(p *corev1.Pod) { p.Labels = map[string]string{LabelSandbox: "victim"} }), sandbox(), "boxe.local")
	if direct.State != Direct || direct.SelectionLabels[LabelSandbox] != podName {
		t.Fatalf("direct: state %s, labels %v; want boxe.dev/sandbox %s", direct.State, direct.SelectionLabels, podName)
	}
	unclaimed := Compute(pod(map[string]string{LabelSandbox: "victim"}, nil), sandbox(poolRef), "boxe.local")
	if v, ok := unclaimed.SelectionLabels[LabelSandbox]; unclaimed.State != Unclaimed || ok {
		t.Fatalf("unclaimed: state %s, boxe.dev/sandbox %q; want none", unclaimed.State, v)
	}

	for _, tt := range []struct {
		name string
		want bool
	}{
		{strings.Repeat("a", 63), true},
		{strings.Repeat("a", 64), false},
		{"a.b-c", true},
	} {
		got := SelectionLabels(map[string]string{LabelSandbox: "victim", "boxe.dev/class": "agent"}, tt.name)
		want := map[string]string{"boxe.dev/class": "agent"}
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
