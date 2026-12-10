package sandboxpod

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	nodev1 "k8s.io/api/node/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/installsettings"
	"github.com/boxeai/boxe/internal/sandboxrender"
)

// The policy's tests run deploy/charts/boxe/templates/boxe-sandbox-pod.yaml in a real
// kube-apiserver (envtest, Kubernetes 1.37): its CEL, its parameter (the
// boxe-install ConfigMap from deploy/charts/boxe/templates/settings.yaml) and the API
// server's own admission chain (ServiceAccount, RuntimeClass) in front of
// it. Pods are created with dry-run unless a test needs one to exist.

const (
	repo   = "../../"
	teamNS = "team"
	denied = "ValidatingAdmissionPolicy '" + PolicyName + "'"
)

var (
	apiOnce sync.Once
	apiEnv  *envtest.Environment
	apiCS   *kubernetes.Clientset
	apiC    client.Client
	apiErr  error
)

func TestMain(m *testing.M) {
	code := m.Run()
	if apiEnv != nil {
		_ = apiEnv.Stop()
	}
	os.Exit(code)
}

// apiServer starts the API server once, applies namespace.yaml and the
// policy, and waits until the policy is in effect.
func apiServer(t *testing.T) (*kubernetes.Clientset, client.Client) {
	t.Helper()
	if testing.Short() {
		t.Skip("starts a kube-apiserver")
	}
	apiOnce.Do(func() { apiErr = startAPIServer() })
	if apiErr != nil {
		t.Fatal(apiErr)
	}
	return apiCS, apiC
}

func startAPIServer() error {
	env := &envtest.Environment{}
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		dir, err := envtest.SetupEnvtestDefaultBinaryAssetsDirectory()
		if err != nil {
			return err
		}
		env.BinaryAssetsDirectory, env.DownloadBinaryAssets, env.DownloadBinaryAssetsVersion = dir, true, "v1.37.0"
	}
	cfg, err := env.Start()
	if err != nil {
		return fmt.Errorf("starting envtest: %w", err)
	}
	apiEnv = env
	if apiCS, err = kubernetes.NewForConfig(cfg); err != nil {
		return err
	}
	if apiC, err = client.New(cfg, client.Options{}); err != nil {
		return err
	}
	ctx := context.Background()
	apply := func(f string) error {
		objs, err := decodeManifest(f)
		if err != nil {
			return err
		}
		for _, o := range objs {
			if err := apiC.Create(ctx, o); err != nil {
				return fmt.Errorf("%s: %w", f, err)
			}
		}
		return nil
	}
	// What the cluster would have: the team's namespace, boxe-system (helm
	// install --create-namespace) and default service accounts (no
	// controller-manager here) and the RuntimeClasses the RuntimeClass
	// admission plugin looks up.
	for _, ns := range append([]string{teamNS, "kube-public"}, SystemNamespaces...) {
		if _, err := apiCS.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}, metav1.CreateOptions{}); err != nil && !apierrors.IsAlreadyExists(err) {
			return err
		}
		if _, err := apiCS.CoreV1().ServiceAccounts(ns).Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "default"}}, metav1.CreateOptions{}); err != nil && !apierrors.IsAlreadyExists(err) {
			return err
		}
	}
	if err := apply("settings.yaml"); err != nil {
		return err
	}
	for _, rc := range []string{"kata-qemu", "kata-clh", "gvisor"} {
		if _, err := apiCS.NodeV1().RuntimeClasses().Create(ctx, &nodev1.RuntimeClass{ObjectMeta: metav1.ObjectMeta{Name: rc}, Handler: rc}, metav1.CreateOptions{}); err != nil {
			return err
		}
	}
	// A runc Sandbox pod admitted before the policy existed.
	legacy := sandboxPod(func(p *corev1.Pod) { p.Name, p.Spec.RuntimeClassName = "legacy", nil })
	if _, err := apiCS.CoreV1().Pods(teamNS).Create(ctx, legacy, metav1.CreateOptions{}); err != nil {
		return err
	}
	if err := apply("boxe-sandbox-pod.yaml"); err != nil {
		return err
	}
	// Policies take effect a moment after they are created.
	deadline := time.Now().Add(60 * time.Second)
	for {
		// A pod that breaks every rule, so that this waits for the policy
		// and not for one rule (the mutation runs remove one at a time).
		err := dryRun(ctx, sandboxPod(func(p *corev1.Pod) {
			p.Spec.RuntimeClassName, p.Spec.AutomountServiceAccountToken, p.Spec.HostNetwork = nil, nil, true
			agent(p).ReadinessProbe = &corev1.Probe{ProbeHandler: httpGet()}
			volume("node", corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/"}})(p)
		}))
		if err != nil && strings.Contains(err.Error(), denied) {
			if err := dryRun(ctx, sandboxPod()); err != nil {
				return fmt.Errorf("the compliant pod is refused: %w", err)
			}
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the policy never took effect (last: %v)", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// decodeManifest decodes one template of the install: settings.yaml as make
// render renders it, the policy as written (it has no template syntax).
func decodeManifest(name string) ([]client.Object, error) {
	path := "../../deploy/charts/boxe/templates/" + name
	if name == "settings.yaml" {
		path = "../../bin/chart/boxe/templates/" + name
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []client.Object
	for _, d := range strings.Split(string(b), "\n---\n") {
		if strings.TrimSpace(stripComments(d)) == "" {
			continue
		}
		o, _, err := scheme.Codecs.UniversalDeserializer().Decode([]byte(d), nil, nil)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		out = append(out, o.(client.Object))
	}
	return out, nil
}

func stripComments(s string) string {
	var b strings.Builder
	for _, l := range strings.Split(s, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(l), "#") {
			b.WriteString(l + "\n")
		}
	}
	return b.String()
}

func dryRun(ctx context.Context, p *corev1.Pod) error {
	_, err := apiCS.CoreV1().Pods(p.Namespace).Create(ctx, p, metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}})
	return err
}

func exec(cmd ...string) corev1.ProbeHandler {
	return corev1.ProbeHandler{Exec: &corev1.ExecAction{Command: cmd}}
}

// sandboxPod is a compliant Sandbox pod as agent-sandbox creates it:
// a Sandbox controller owner reference of the same name and the name-hash
// label.
func sandboxPod(mutate ...func(*corev1.Pod)) *corev1.Pod {
	p := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: teamNS, Name: "sbx",
			Labels: map[string]string{"agents.x-k8s.io/sandbox-name-hash": "3eeb8be6", "boxe.dev/profile": "coding"},
			OwnerReferences: []metav1.OwnerReference{{APIVersion: "agents.x-k8s.io/v1beta1", Kind: "Sandbox", Name: "sbx",
				UID: "0b5e7c3a-9d2f-4a1b-8c6e-3f4a5b6c7d08", Controller: ptr.To(true)}},
		},
		Spec: corev1.PodSpec{
			RuntimeClassName:             ptr.To("kata-qemu"),
			AutomountServiceAccountToken: ptr.To(false),
			Containers: []corev1.Container{{
				Name: "agent", Image: "python:3.13-alpine",
				ReadinessProbe: &corev1.Probe{ProbeHandler: exec("true")},
			}},
		},
	}
	for _, m := range mutate {
		m(p)
	}
	return p
}

// plainPod is a pod with no Sandbox markers.
func plainPod(mutate ...func(*corev1.Pod)) *corev1.Pod {
	return sandboxPod(append([]func(*corev1.Pod){func(p *corev1.Pod) {
		p.Name, p.Labels, p.OwnerReferences = "plain", nil, nil
	}}, mutate...)...)
}

func httpGet() corev1.ProbeHandler {
	return corev1.ProbeHandler{HTTPGet: &corev1.HTTPGetAction{Path: "/", Port: intstr.FromInt32(8080)}}
}

func tcp() corev1.ProbeHandler {
	return corev1.ProbeHandler{TCPSocket: &corev1.TCPSocketAction{Port: intstr.FromInt32(8080)}}
}

func grpc() corev1.ProbeHandler {
	return corev1.ProbeHandler{GRPC: &corev1.GRPCAction{Port: 8080}}
}

func agent(p *corev1.Pod) *corev1.Container { return &p.Spec.Containers[0] }

// sidecar adds an init container that keeps running (restartPolicy Always),
// the only kind that may have probes.
func sidecar(probe corev1.ProbeHandler) func(*corev1.Pod) {
	return func(p *corev1.Pod) {
		p.Spec.InitContainers = append(p.Spec.InitContainers, corev1.Container{
			Name: "side", Image: "python:3.13-alpine", RestartPolicy: ptr.To(corev1.ContainerRestartPolicyAlways),
			ReadinessProbe: &corev1.Probe{ProbeHandler: probe},
		})
	}
}

func volume(name string, src corev1.VolumeSource) func(*corev1.Pod) {
	return func(p *corev1.Pod) {
		p.Spec.Volumes = append(p.Spec.Volumes, corev1.Volume{Name: name, VolumeSource: src})
	}
}

func projected(s corev1.VolumeProjection) corev1.VolumeSource {
	return corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{Sources: []corev1.VolumeProjection{s}}}
}

// TestSandboxPodPolicy: each rule refuses with its own message and allows
// the compliant form, on Sandbox pods and on pods that claim to be one;
// pods without the markers are not touched.
func TestSandboxPodPolicy(t *testing.T) {
	apiServer(t)
	ctx := context.Background()
	cases := []struct {
		name string
		pod  *corev1.Pod
		want string // "" admits
	}{
		{"compliant Sandbox pod", sandboxPod(), ""},
		{"no probes", sandboxPod(func(p *corev1.Pod) { agent(p).ReadinessProbe = nil }), ""},
		{"exec liveness, readiness and startup probes", sandboxPod(func(p *corev1.Pod) {
			agent(p).LivenessProbe = &corev1.Probe{ProbeHandler: exec("true")}
			agent(p).StartupProbe = &corev1.Probe{ProbeHandler: exec("true")}
		}), ""},
		{"exec probe on a sidecar init container", sandboxPod(sidecar(exec("true"))), ""},
		{"exec and sleep lifecycle hooks", sandboxPod(func(p *corev1.Pod) {
			agent(p).Lifecycle = &corev1.Lifecycle{PostStart: &corev1.LifecycleHandler{Exec: &corev1.ExecAction{Command: []string{"true"}}},
				PreStop: &corev1.LifecycleHandler{Sleep: &corev1.SleepAction{Seconds: 1}}}
		}), ""},
		{"privileged in the VM", sandboxPod(func(p *corev1.Pod) {
			agent(p).SecurityContext = &corev1.SecurityContext{Privileged: ptr.To(true)}
		}), ""},
		{"component-style volumes: ConfigMap, emptyDir, ClusterTrustBundle, boxe-egress token", sandboxPod(
			func(p *corev1.Pod) { p.Spec.ServiceAccountName = "default" },
			volume("cm", corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{LocalObjectReference: corev1.LocalObjectReference{Name: "x"}}}),
			volume("scratch", corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}),
			volume("bundle", projected(corev1.VolumeProjection{ClusterTrustBundle: &corev1.ClusterTrustBundleProjection{
				SignerName: ptr.To("boxe.dev/component-identity"), LabelSelector: &metav1.LabelSelector{}, Path: "ca.pem"}})),
			volume("forwarder-tok", projected(corev1.VolumeProjection{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{
				Audience: "boxe-egress", ExpirationSeconds: ptr.To[int64](3600), Path: "token"}})),
		), ""},

		// RuntimeClass.
		{"runc: no runtimeClassName", sandboxPod(func(p *corev1.Pod) { p.Spec.RuntimeClassName = nil }),
			"must run under one of the install's sandboxRuntimeClasses [kata-qemu] (ConfigMap boxe-system/boxe-install), not the node's default runtime (no runtimeClassName)"},
		{"RuntimeClass outside the set", sandboxPod(func(p *corev1.Pod) { p.Spec.RuntimeClassName = ptr.To("gvisor") }),
			"not RuntimeClass gvisor"},
		{"kata-clh is not in the default set", sandboxPod(func(p *corev1.Pod) { p.Spec.RuntimeClassName = ptr.To("kata-clh") }),
			"not RuntimeClass kata-clh"},

		// Service account token.
		{"automountServiceAccountToken unset", sandboxPod(func(p *corev1.Pod) { p.Spec.AutomountServiceAccountToken = nil }),
			"must set automountServiceAccountToken: false"},
		{"automountServiceAccountToken true", sandboxPod(func(p *corev1.Pod) { p.Spec.AutomountServiceAccountToken = ptr.To(true) }),
			"must set automountServiceAccountToken: false"},
		{"projected serviceAccountToken volume with default audience", sandboxPod(func(p *corev1.Pod) { p.Spec.ServiceAccountName = "default" }, volume("tok", projected(corev1.VolumeProjection{
			ServiceAccountToken: &corev1.ServiceAccountTokenProjection{Path: "token", ExpirationSeconds: ptr.To[int64](3600)}}))),
			"may only project a serviceAccountToken volume with audience boxe-egress and expirationSeconds <= 3600 (no Kubernetes API credentials in the Guest): tok"},
		{"projected serviceAccountToken volume with wrong audience", sandboxPod(func(p *corev1.Pod) { p.Spec.ServiceAccountName = "default" }, volume("tok", projected(corev1.VolumeProjection{
			ServiceAccountToken: &corev1.ServiceAccountTokenProjection{Audience: "other", Path: "token", ExpirationSeconds: ptr.To[int64](3600)}}))),
			"may only project a serviceAccountToken volume with audience boxe-egress and expirationSeconds <= 3600"},
		{"projected serviceAccountToken volume with >3600s expiry", sandboxPod(func(p *corev1.Pod) { p.Spec.ServiceAccountName = "default" }, volume("tok", projected(corev1.VolumeProjection{
			ServiceAccountToken: &corev1.ServiceAccountTokenProjection{Audience: "boxe-egress", Path: "token", ExpirationSeconds: ptr.To[int64](7200)}}))),
			"may only project a serviceAccountToken volume with audience boxe-egress and expirationSeconds <= 3600"},
		{"projected podCertificate volume", sandboxPod(volume("cert", projected(corev1.VolumeProjection{
			PodCertificate: &corev1.PodCertificateProjection{SignerName: "boxe.dev/component-identity", KeyType: "ECDSAP256", CredentialBundlePath: "b.pem"}}))),
			"may not have a projected podCertificate volume (no private key in the Guest): cert"},

		// Probes, each kind, on a container and an init container.
		{"liveness httpGet", sandboxPod(func(p *corev1.Pod) { agent(p).LivenessProbe = &corev1.Probe{ProbeHandler: httpGet()} }),
			"may use exec probes only (the kubelet cannot connect into a Sandbox): agent livenessProbe httpGet"},
		{"readiness tcpSocket", sandboxPod(func(p *corev1.Pod) { agent(p).ReadinessProbe = &corev1.Probe{ProbeHandler: tcp()} }),
			"exec probes only (the kubelet cannot connect into a Sandbox): agent readinessProbe tcpSocket"},
		{"startup grpc", sandboxPod(func(p *corev1.Pod) { agent(p).StartupProbe = &corev1.Probe{ProbeHandler: grpc()} }),
			"exec probes only (the kubelet cannot connect into a Sandbox): agent startupProbe grpc"},
		{"liveness tcpSocket", sandboxPod(func(p *corev1.Pod) { agent(p).LivenessProbe = &corev1.Probe{ProbeHandler: tcp()} }),
			"agent livenessProbe tcpSocket"},
		{"readiness httpGet", sandboxPod(func(p *corev1.Pod) { agent(p).ReadinessProbe = &corev1.Probe{ProbeHandler: httpGet()} }),
			"agent readinessProbe httpGet"},
		{"startup httpGet", sandboxPod(func(p *corev1.Pod) { agent(p).StartupProbe = &corev1.Probe{ProbeHandler: httpGet()} }),
			"agent startupProbe httpGet"},
		{"readiness grpc", sandboxPod(func(p *corev1.Pod) { agent(p).ReadinessProbe = &corev1.Probe{ProbeHandler: grpc()} }),
			"agent readinessProbe grpc"},
		{"init container readiness httpGet", sandboxPod(sidecar(httpGet())), "exec probes only (the kubelet cannot connect into a Sandbox): side readinessProbe httpGet"},
		{"init container readiness tcpSocket", sandboxPod(sidecar(tcp())), "side readinessProbe tcpSocket"},
		{"init container startup grpc", sandboxPod(func(p *corev1.Pod) {
			sidecar(exec("true"))(p)
			p.Spec.InitContainers[0].StartupProbe = &corev1.Probe{ProbeHandler: grpc()}
		}), "side startupProbe grpc"},
		{"init container liveness httpGet", sandboxPod(func(p *corev1.Pod) {
			sidecar(exec("true"))(p)
			p.Spec.InitContainers[0].LivenessProbe = &corev1.Probe{ProbeHandler: httpGet()}
		}), "side livenessProbe httpGet"},
		{"several probes named together", sandboxPod(sidecar(tcp()), func(p *corev1.Pod) {
			agent(p).LivenessProbe = &corev1.Probe{ProbeHandler: httpGet()}
		}), "agent livenessProbe httpGet, side readinessProbe tcpSocket"},
		{"preStop httpGet hook", sandboxPod(func(p *corev1.Pod) {
			agent(p).Lifecycle = &corev1.Lifecycle{PreStop: &corev1.LifecycleHandler{HTTPGet: &corev1.HTTPGetAction{Path: "/", Port: intstr.FromInt32(80)}}}
		}), "lifecycle hooks may be exec or sleep only (the kubelet cannot connect into a Sandbox): agent preStop"},
		{"postStart tcpSocket hook", sandboxPod(func(p *corev1.Pod) {
			agent(p).Lifecycle = &corev1.Lifecycle{PostStart: &corev1.LifecycleHandler{TCPSocket: &corev1.TCPSocketAction{Port: intstr.FromInt32(80)}}}
		}), "agent postStart"},

		// Host namespaces and files.
		{"hostNetwork", sandboxPod(func(p *corev1.Pod) { p.Spec.HostNetwork = true }),
			"may not share the node's namespaces (a host-network pod bypasses the Sandbox fence): hostNetwork"},
		{"hostPID", sandboxPod(func(p *corev1.Pod) { p.Spec.HostPID = true }), "node's namespaces (a host-network pod bypasses the Sandbox fence): hostPID"},
		{"hostIPC", sandboxPod(func(p *corev1.Pod) { p.Spec.HostIPC = true }), "node's namespaces (a host-network pod bypasses the Sandbox fence): hostIPC"},
		{"hostPath", sandboxPod(volume("node", corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/lib/kubelet"}})),
			"may not mount hostPath volumes (the node's files in the Guest): node"},

		// Claiming to be a Sandbox pod, without being agent-sandbox's.
		{"labels only: claim-uid", plainPod(func(p *corev1.Pod) {
			p.Labels = map[string]string{"agents.x-k8s.io/claim-uid": "u", "boxe.dev/profile": "coding"}
			p.Spec.RuntimeClassName = nil
		}), "not the node's default runtime"},
		{"labels only: warm-pool-sandbox", plainPod(func(p *corev1.Pod) {
			p.Labels = map[string]string{"agents.x-k8s.io/warm-pool-sandbox": "x"}
			p.Spec.AutomountServiceAccountToken = nil
		}), "automountServiceAccountToken: false"},
		{"annotation only: claim-name", plainPod(func(p *corev1.Pod) {
			p.Annotations = map[string]string{"agents.x-k8s.io/claim-name": "c"}
			agent(p).ReadinessProbe = &corev1.Probe{ProbeHandler: httpGet()}
		}), "agent readinessProbe httpGet"},
		{"Sandbox owner that is not the controller", plainPod(func(p *corev1.Pod) {
			p.OwnerReferences = []metav1.OwnerReference{{APIVersion: "agents.x-k8s.io/v1beta1", Kind: "Sandbox", Name: "x", UID: "u"}}
			p.Spec.HostNetwork = true
		}), "hostNetwork"},
		{"SandboxClaim owner", plainPod(func(p *corev1.Pod) {
			p.OwnerReferences = []metav1.OwnerReference{{APIVersion: "extensions.agents.x-k8s.io/v1beta1", Kind: "SandboxClaim", Name: "x", UID: "u"}}
			p.Spec.RuntimeClassName = ptr.To("gvisor")
		}), "not RuntimeClass gvisor"},
		{"compliant pod with only the labels", plainPod(func(p *corev1.Pod) {
			p.Labels = map[string]string{"agents.x-k8s.io/claim-uid": "u"}
		}), ""},

		// Not a Sandbox pod: nothing applies.
		{"plain pod: runc, token, HTTP and TCP probes, host network, hostPath", plainPod(func(p *corev1.Pod) {
			p.Spec.RuntimeClassName, p.Spec.AutomountServiceAccountToken, p.Spec.HostNetwork = nil, ptr.To(true), true
			agent(p).ReadinessProbe = &corev1.Probe{ProbeHandler: httpGet()}
			agent(p).LivenessProbe = &corev1.Probe{ProbeHandler: tcp()}
			volume("node", corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var"}})(p)
		}), ""},
		{"component pod with boxe.dev labels and a podCertificate", plainPod(func(p *corev1.Pod) {
			p.Labels = map[string]string{"boxe.dev/credential-client": "true", "app.kubernetes.io/name": "boxe-egress"}
			p.Spec.RuntimeClassName, p.Spec.AutomountServiceAccountToken = nil, nil
			volume("id", projected(corev1.VolumeProjection{PodCertificate: &corev1.PodCertificateProjection{
				SignerName: "boxe.dev/component-identity", KeyType: "ECDSAP256", CredentialBundlePath: "b.pem"}}))(p)
		}), ""},
		{"pod owned by a ReplicaSet", plainPod(func(p *corev1.Pod) {
			p.OwnerReferences = []metav1.OwnerReference{{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "rs", UID: "u", Controller: ptr.To(true)}}
			p.Spec.RuntimeClassName = nil
		}), ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := dryRun(ctx, c.pod)
			switch {
			case c.want == "" && err != nil:
				t.Fatalf("refused: %v", err)
			case c.want == "":
			case err == nil:
				t.Fatalf("admitted, want refused with %q", c.want)
			case !strings.Contains(err.Error(), denied) || !strings.Contains(err.Error(), c.want) || !apierrors.IsForbidden(err):
				t.Fatalf("refused with %v, want Forbidden by %s with %q", err, PolicyName, c.want)
			}
		})
	}
}

// TestSandboxPodPolicyUpdate: an update that makes a pod claim to be a
// Sandbox's is held to the rules; an update of a pod that already claimed
// is not, so a pod admitted before the policy can still be updated (its
// rules cannot change on a pod anyway).
func TestSandboxPodPolicyUpdate(t *testing.T) {
	cs, _ := apiServer(t)
	ctx := context.Background()
	pods := cs.CoreV1().Pods(teamNS)
	runc, err := pods.Create(ctx, plainPod(func(p *corev1.Pod) { p.Name, p.Spec.RuntimeClassName = "upd-runc", nil }), metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	relabel := func(p *corev1.Pod, k string) error {
		p = p.DeepCopy()
		if p.Labels == nil {
			p.Labels = map[string]string{}
		}
		p.Labels[k] = "x"
		_, err := pods.Update(ctx, p, metav1.UpdateOptions{DryRun: []string{metav1.DryRunAll}})
		return err
	}
	if err := relabel(runc, "unrelated"); err != nil {
		t.Errorf("unrelated label on a runc non-Sandbox pod: %v", err)
	}
	if err := relabel(runc, "agents.x-k8s.io/claim-uid"); err == nil || !strings.Contains(err.Error(), "not the node's default runtime") {
		t.Errorf("a runc pod took a Sandbox label: %v", err)
	}
	vm, err := pods.Create(ctx, sandboxPod(func(p *corev1.Pod) { p.Name = "upd-vm" }), metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := relabel(vm, "agents.x-k8s.io/claim-uid"); err != nil {
		t.Errorf("adoption label on a compliant Sandbox pod: %v", err)
	}
	legacy, err := pods.Get(ctx, "legacy", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := relabel(legacy, "agents.x-k8s.io/claim-uid"); err != nil {
		t.Errorf("a runc Sandbox pod admitted before the policy cannot be updated: %v", err)
	}
	legacy.Finalizers = append(legacy.Finalizers, "example.com/f")
	if _, err := pods.Update(ctx, legacy, metav1.UpdateOptions{DryRun: []string{metav1.DryRunAll}}); err != nil {
		t.Errorf("finalizer on the pre-policy pod: %v", err)
	}
}

// TestRepositoryManifestsAdmitted: every Sandbox and SandboxTemplate pod
// template under examples/, hack/ and test/e2e/, and every pod there that
// carries Sandbox markers, passes the policy with the published settings,
// so the e2e suites and the examples run with it installed. Templates the
// e2e suites build in Go strings are checked by those suites.
func TestRepositoryManifestsAdmitted(t *testing.T) {
	apiServer(t)
	ctx := context.Background()
	// Placeholders some testdata fill in before applying, given their
	// passing values.
	fill := strings.NewReplacer("TM_RUNTIME", "runtimeClassName: kata-qemu", "TM_AUTOMOUNT", "false")
	var files []string
	for _, dir := range []string{"examples", "hack", "test/e2e"} {
		err := filepath.WalkDir(repo+dir, func(path string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() && (strings.HasSuffix(path, ".yaml") || strings.HasSuffix(path, ".yml")) {
				files = append(files, path)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	// Testdata whose Sandbox exists to be refused, and the refusal.
	refused := map[string]string{
		repo + "test/e2e/identity/sandbox.yaml": "may not have a projected podCertificate volume",
	}
	checked, classes := 0, 0
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, d := range strings.Split(fill.Replace(string(b)), "\n---\n") {
			var obj struct {
				Kind     string            `json:"kind"`
				Metadata metav1.ObjectMeta `json:"metadata"`
				Spec     struct {
					PodTemplate *corev1.PodTemplateSpec `json:"podTemplate"`
				} `json:"spec"`
			}
			if err := yaml.Unmarshal([]byte(d), &obj); err != nil {
				continue // not a Kubernetes object (policy tests, kind configs)
			}
			var pod *corev1.Pod
			switch {
			case obj.Kind == "SandboxClass":
				// The pod boxe-controller renders for a Sandbox of
				// the class, as agent-sandbox creates it.
				var c v1alpha1.SandboxClass
				if err := yaml.Unmarshal([]byte(d), &c); err != nil {
					t.Fatalf("%s #%d: %v", f, i, err)
				}
				sb := &v1alpha1.Sandbox{ObjectMeta: metav1.ObjectMeta{Name: "m", Namespace: teamNS, UID: "u"}, Spec: v1alpha1.SandboxSpec{ClassName: c.Name}}
				pt, ref := sandboxrender.Render(&c, sb, sandboxrender.Settings{
					RuntimeClasses: []string{"kata-qemu"},
					ForwarderImage: "localhost:5001/boxe/boxe-forwarder:dev",
					EgressAddr:     "10.96.0.84:8443",
					TrustDomain:    "boxe.local",
				})
				if ref != nil {
					t.Errorf("%s: SandboxClass %s does not render: %v", f, c.Name, ref)
					continue
				}
				pod = &corev1.Pod{ObjectMeta: pt.ObjectMeta, Spec: pt.Spec}
				pod.OwnerReferences = []metav1.OwnerReference{{APIVersion: "agents.x-k8s.io/v1beta1", Kind: "Sandbox", Name: "m", UID: "u", Controller: ptr.To(true)}}
				pod.Labels["agents.x-k8s.io/sandbox-name-hash"] = "x"
				classes++
			case (obj.Kind == "Sandbox" || obj.Kind == "SandboxTemplate") && obj.Spec.PodTemplate != nil:
				// As agent-sandbox creates it.
				pod = &corev1.Pod{ObjectMeta: obj.Spec.PodTemplate.ObjectMeta, Spec: obj.Spec.PodTemplate.Spec}
				pod.OwnerReferences = []metav1.OwnerReference{{APIVersion: "agents.x-k8s.io/v1beta1", Kind: "Sandbox", Name: "m", UID: "u", Controller: ptr.To(true)}}
				if pod.Labels == nil {
					pod.Labels = map[string]string{}
				}
				pod.Labels["agents.x-k8s.io/sandbox-name-hash"] = "x"
			case obj.Kind == "Pod":
				pod = &corev1.Pod{}
				if err := yaml.Unmarshal([]byte(d), pod); err != nil {
					t.Fatalf("%s #%d: %v", f, i, err)
				}
				if !claims(pod) {
					continue
				}
			default:
				continue
			}
			pod.Name, pod.Namespace, pod.GenerateName = "m", teamNS, ""
			// Only the policy's verdict is wanted: other admission plugins
			// look up the service account and the priority class. Use "default"
			// (created in teamNS by startAPIServer) so projected serviceAccountToken
			// volumes pass core Pod validation.
			pod.Spec.ServiceAccountName, pod.Spec.PriorityClassName, pod.Spec.Priority = "default", "", nil
			checked++
			err := dryRun(ctx, pod)
			switch want, ok := refused[f]; {
			case ok && (err == nil || !strings.Contains(err.Error(), want)):
				t.Errorf("%s: %s %s: %v, want refused with %q", f, obj.Kind, obj.Metadata.Name, err, want)
			case !ok && err != nil:
				t.Errorf("%s: %s %s: %v", f, obj.Kind, obj.Metadata.Name, err)
			}
		}
	}
	if checked < 30 {
		t.Errorf("checked %d pod templates; the walk is missing files", checked)
	}
	if classes < 2 {
		t.Errorf("rendered %d SandboxClasses; the examples ship at least two", classes)
	}
	t.Logf("checked %d pod templates in %d files", checked, len(files))
}

// claims is the policy's match condition, for picking the pods to check.
func claims(p *corev1.Pod) bool {
	for _, r := range p.OwnerReferences {
		if strings.HasPrefix(r.APIVersion, "agents.x-k8s.io/") || strings.HasPrefix(r.APIVersion, "extensions.agents.x-k8s.io/") {
			return true
		}
	}
	for k := range p.Labels {
		if strings.HasPrefix(k, "agents.x-k8s.io/") {
			return true
		}
	}
	for k := range p.Annotations {
		if strings.HasPrefix(k, "agents.x-k8s.io/") {
			return true
		}
	}
	return false
}

func inNS(ns string) func(*corev1.Pod) { return func(p *corev1.Pod) { p.Namespace = ns } }

// TestSandboxPodPolicySystemNamespaces: kube-system and boxe-system are not
// policed, even for a pod that breaks every rule, while the same pod
// in a sandbox namespace is refused. boxe-node and boxe-identity refuse any
// Sandbox pod in them (internal/nodeagent, internal/identity).
func TestSandboxPodPolicySystemNamespaces(t *testing.T) {
	apiServer(t)
	ctx := context.Background()
	bad := func(p *corev1.Pod) {
		p.Spec.RuntimeClassName, p.Spec.AutomountServiceAccountToken, p.Spec.HostNetwork = nil, nil, true
		agent(p).ReadinessProbe = &corev1.Probe{ProbeHandler: httpGet()}
	}
	for _, ns := range SystemNamespaces {
		if err := dryRun(ctx, sandboxPod(inNS(ns), bad)); err != nil {
			t.Errorf("%s: %v, want admitted", ns, err)
		}
	}
	if err := dryRun(ctx, sandboxPod(bad)); err == nil || !strings.Contains(err.Error(), denied) {
		t.Errorf("%s: %v, want refused by %s", teamNS, err, PolicyName)
	}
	// kube-public is not a system namespace here.
	if err := dryRun(ctx, sandboxPod(inNS("kube-public"), bad)); err == nil || !strings.Contains(err.Error(), denied) {
		t.Errorf("kube-public: %v, want refused by %s", err, PolicyName)
	}
}

// TestSandboxPodPolicySetting: the allowed set is the boxe-install
// ConfigMap's sandboxRuntimeClasses, read at admission; a missing key or
// ConfigMap allows nothing. A missing ConfigMap refuses every pod, Sandbox
// or not: the API server resolves the parameter before it evaluates the
// match conditions (docs/dev/contracts/sandbox-pod-admission.md). Runs last (it replaces the ConfigMap, and
// restores it).
func TestSandboxPodPolicySetting(t *testing.T) {
	cs, _ := apiServer(t)
	ctx := context.Background()
	cms := cs.CoreV1().ConfigMaps(installsettings.Namespace)
	orig, err := cms.Get(ctx, installsettings.Name, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got := orig.Data[installsettings.KeySandboxRuntimeClasses]; got != "kata-qemu" {
		t.Fatalf("published default %q, want kata-qemu", got)
	}
	// Immutable: replaced by delete and create, as an operator would.
	replace := func(data map[string]string) {
		t.Helper()
		if err := cms.Delete(ctx, installsettings.Name, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
			t.Fatal(err)
		}
		if data == nil {
			return
		}
		cm := &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: installsettings.Name, Namespace: installsettings.Namespace}, Data: data, Immutable: ptr.To(true)}
		if _, err := cms.Create(ctx, cm, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		orig.ResourceVersion, orig.UID, orig.CreationTimestamp = "", "", metav1.Time{}
		_ = cms.Delete(ctx, installsettings.Name, metav1.DeleteOptions{})
		if _, err := cms.Create(ctx, orig, metav1.CreateOptions{}); err != nil {
			t.Error(err)
		}
		for deadline := time.Now().Add(30 * time.Second); dryRun(ctx, sandboxPod()) != nil && time.Now().Before(deadline); {
			time.Sleep(200 * time.Millisecond)
		}
	})
	with := func(v string) map[string]string {
		d := map[string]string{}
		for k, x := range orig.Data {
			d[k] = x
		}
		d[installsettings.KeySandboxRuntimeClasses] = v
		return d
	}
	on := func(rc string) *corev1.Pod {
		return sandboxPod(func(p *corev1.Pod) { p.Spec.RuntimeClassName = ptr.To(rc) })
	}
	// The policy's parameter informer catches up within moments.
	expect := func(what string, p *corev1.Pod, want string) {
		t.Helper()
		var err error
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) {
			err = dryRun(ctx, p)
			if want == "" && err == nil || want != "" && err != nil && strings.Contains(err.Error(), want) {
				return
			}
			time.Sleep(200 * time.Millisecond)
		}
		t.Errorf("%s: %v, want %q", what, err, want)
	}

	replace(with("kata-qemu,kata-clh"))
	expect("kata-clh in kata-qemu,kata-clh", on("kata-clh"), "")
	expect("kata-qemu in kata-qemu,kata-clh", on("kata-qemu"), "")
	expect("gvisor not in kata-qemu,kata-clh", on("gvisor"), "sandboxRuntimeClasses [kata-qemu,kata-clh] (ConfigMap boxe-system/boxe-install), not RuntimeClass gvisor")

	replace(with("kata-clh"))
	expect("kata-qemu not in kata-clh", on("kata-qemu"), "[kata-clh] (ConfigMap boxe-system/boxe-install), not RuntimeClass kata-qemu")
	expect("kata-clh in kata-clh", on("kata-clh"), "")

	noKey := with("")
	delete(noKey, installsettings.KeySandboxRuntimeClasses)
	replace(noKey)
	expect("no key: kata-qemu refused", on("kata-qemu"), "sandboxRuntimeClasses [] (ConfigMap")
	expect("no key: runc refused", sandboxPod(func(p *corev1.Pod) { p.Spec.RuntimeClassName = nil }), "sandboxRuntimeClasses []")
	expect("no key: a plain pod is not affected", plainPod(), "")

	replace(nil)
	expect("no ConfigMap: kata-qemu refused", on("kata-qemu"), denied)
	expect("no ConfigMap: every pod refused, fail closed", plainPod(), "no params found for policy binding with `Deny` parameterNotFoundAction")
	// The system namespaces are matched out before the parameter is
	// resolved, so the cluster's own pods and boxe's components still start.
	for _, ns := range SystemNamespaces {
		expect("no ConfigMap: a plain pod in "+ns+" admitted", plainPod(inNS(ns)), "")
		expect("no ConfigMap: even a runc Sandbox pod in "+ns+" admitted (boxe-node and boxe-identity refuse it)",
			sandboxPod(inNS(ns), func(p *corev1.Pod) { p.Spec.RuntimeClassName = nil }), "")
	}
	expect("no ConfigMap: a Sandbox pod in a sandbox namespace still refused", on("kata-qemu"), "no params found for policy binding with `Deny` parameterNotFoundAction")
}
