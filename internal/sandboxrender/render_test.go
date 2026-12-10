package sandboxrender

import (
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/runner/podspec"
)

var settings = Settings{
	RuntimeClasses: []string{"kata-qemu"},
	TrustDomain:    "boxe.local",
	ForwarderImage: "localhost:5001/boxe/boxe:dev",
	EgressAddr:     "10.96.0.42:8443",
}

func q(s string) *v1alpha1.Quantity { v := v1alpha1.Quantity(s); return &v }

// agentClass is the shipped example class agent (NonRoot).
func agentClass() *v1alpha1.SandboxClass {
	return &v1alpha1.SandboxClass{ObjectMeta: metav1.ObjectMeta{Name: "agent", UID: "class-uid", Generation: 3},
		Spec: v1alpha1.SandboxClassSpec{
			Image: v1alpha1.ClassImage{Default: "boxe/sandbox-base:dev", Allowed: []v1alpha1.ImagePattern{"*"}},
			Resources: v1alpha1.ClassResources{Default: v1alpha1.Resources{CPU: "1", Memory: "1Gi"},
				Max: &v1alpha1.ResourcesMax{CPU: q("4"), Memory: q("8Gi")}},
			Env:    []v1alpha1.EnvVar{{Name: "BOXE_DOCKER", Value: "off"}},
			Labels: map[string]v1alpha1.LabelValue{"boxe.ai/profile": "coding"},
		}}
}

func dockerClass() *v1alpha1.SandboxClass {
	c := agentClass()
	c.Name = "docker"
	c.Spec.Env = nil
	c.Spec.Security = &v1alpha1.ClassSecurity{Level: v1alpha1.SecurityPrivileged}
	c.Spec.Disk = &v1alpha1.ClassDisk{MountPath: "/var/lib/boxe/docker-store", Size: "20Gi"}
	c.Spec.ReadyCommand = []v1alpha1.CommandArg1K{"boxe-guest-ready"}
	return c
}

func box(spec v1alpha1.SandboxSpec) *v1alpha1.Sandbox {
	if spec.ClassName == "" {
		spec.ClassName = "agent"
	}
	return &v1alpha1.Sandbox{ObjectMeta: metav1.ObjectMeta{Name: "alice-coding", Namespace: "research", UID: "11111111-2222-3333-4444-555555555555"}, Spec: spec}
}

func render(t *testing.T, c *v1alpha1.SandboxClass, sb *v1alpha1.Sandbox) corev1.PodTemplateSpec {
	t.Helper()
	p, r := Render(c, sb, settings)
	if r != nil {
		t.Fatalf("refused: %v", r)
	}
	return p
}

func vmSpecOf(t *testing.T, p corev1.PodTemplateSpec) podspec.VMSpec {
	t.Helper()
	raw := p.Annotations[podspec.AnnotationVMSpec]
	if raw == "" {
		t.Fatalf("missing %s annotation", podspec.AnnotationVMSpec)
	}
	spec, err := podspec.Unmarshal(raw)
	if err != nil {
		t.Fatalf("unmarshal vm-spec: %v", err)
	}
	return spec
}

func envMap(envs []string) map[string]string {
	m := map[string]string{}
	for _, e := range envs {
		if k, v, ok := strings.Cut(e, "="); ok {
			m[k] = v
		}
	}
	return m
}

// The node-protecting rules hold at every level, whatever the class says:
// every Anchor Pod is strictly unprivileged, zero-token, and carries only
// boxe.ai/vm-spec.
func TestFixedRules(t *testing.T) {
	root := agentClass()
	root.Spec.Security = &v1alpha1.ClassSecurity{Level: v1alpha1.SecurityRoot, AddCapabilities: []v1alpha1.Capability{"NET_ADMIN"}}
	placed := agentClass()
	placed.Spec.Placement = &v1alpha1.ClassPlacement{NodeSelector: map[string]v1alpha1.LabelValue{"pool": "agents"},
		Tolerations: []corev1.Toleration{{Key: "dedicated", Operator: corev1.TolerationOpExists}}}
	for _, c := range []*v1alpha1.SandboxClass{agentClass(), root, dockerClass(), placed} {
		p := render(t, c, box(v1alpha1.SandboxSpec{}))
		s := p.Spec
		if s.RuntimeClassName != nil {
			t.Errorf("%s: unexpected runtime class %v", c.Name, *s.RuntimeClassName)
		}
		if s.AutomountServiceAccountToken == nil || *s.AutomountServiceAccountToken || s.EnableServiceLinks == nil || *s.EnableServiceLinks {
			t.Errorf("%s: token or service links", c.Name)
		}
		if s.HostNetwork || s.HostPID || s.HostIPC || len(p.Annotations) != 1 || p.Annotations[podspec.AnnotationVMSpec] == "" {
			t.Errorf("%s: host namespaces or annotations %v", c.Name, p.Annotations)
		}
		if s.NodeSelector[LabelSandboxNode] != "true" {
			t.Errorf("%s: node selector %v", c.Name, s.NodeSelector)
		}
		if s.Tolerations[0].Key != LabelSandboxNode || s.Tolerations[0].Operator != corev1.TolerationOpExists {
			t.Errorf("%s: tolerations %v", c.Name, s.Tolerations)
		}
		if len(s.Containers) != 1 || s.Containers[0].Name != ContainerMain || len(s.InitContainers) != 0 {
			t.Errorf("%s: containers=%v initContainers=%v", c.Name, s.Containers, s.InitContainers)
		}
		for _, v := range s.Volumes {
			if v.HostPath != nil {
				t.Errorf("%s: hostPath %s", c.Name, v.Name)
			}
			if v.Projected != nil {
				t.Errorf("%s: unexpected projected volume %s", c.Name, v.Name)
			}
		}
		m := s.Containers[0]
		if !m.Resources.Requests.Cpu().Equal(*m.Resources.Limits.Cpu()) || !m.Resources.Requests.Memory().Equal(*m.Resources.Limits.Memory()) || m.Resources.Limits.Memory().IsZero() {
			t.Errorf("%s: resources %v", c.Name, m.Resources)
		}
		if m.SecurityContext == nil || !*m.SecurityContext.RunAsNonRoot || *m.SecurityContext.Privileged ||
			*m.SecurityContext.AllowPrivilegeEscalation || !*m.SecurityContext.ReadOnlyRootFilesystem ||
			*m.SecurityContext.RunAsUser != podspec.AnchorUID {
			t.Errorf("%s: anchor securityContext %+v", c.Name, m.SecurityContext)
		}
		vm := vmSpecOf(t, p)
		em := envMap(vm.Env)
		for _, n := range TrustEnv {
			if em[n] != TrustBundle {
				t.Errorf("%s: %s not the trust bundle", c.Name, n)
			}
		}
		if m.ReadinessProbe == nil || m.ReadinessProbe.Exec == nil {
			t.Errorf("%s: missing exec readiness probe", c.Name)
		}
		if p.Labels[LabelClass] != c.Name || p.Labels["boxe.ai/profile"] != "coding" {
			t.Errorf("%s: labels %v", c.Name, p.Labels)
		}
	}
	p := render(t, placed, box(v1alpha1.SandboxSpec{}))
	if p.Spec.NodeSelector["pool"] != "agents" || len(p.Spec.Tolerations) != 2 {
		t.Errorf("placement %v %v", p.Spec.NodeSelector, p.Spec.Tolerations)
	}
}

// One VMSpec security shape per level; the Anchor Pod itself stays unprivileged.
func TestSecurityLevels(t *testing.T) {
	p := render(t, agentClass(), box(v1alpha1.SandboxSpec{}))
	vm := vmSpecOf(t, p)
	if vm.SecurityLevel != "NonRoot" || vm.RunAsUser != 1000 || vm.RunAsGroup != 1000 {
		t.Errorf("NonRoot vm %+v", vm)
	}
	c := agentClass()
	c.Spec.Security = &v1alpha1.ClassSecurity{}
	if got := vmSpecOf(t, render(t, c, box(v1alpha1.SandboxSpec{}))); got.RunAsUser != 1000 {
		t.Errorf("empty level: %+v", got)
	}

	c = agentClass()
	c.Spec.Security = &v1alpha1.ClassSecurity{RunAsUser: ptr(int64(4242)), RunAsGroup: ptr(int64(5151))}
	if got := vmSpecOf(t, render(t, c, box(v1alpha1.SandboxSpec{}))); got.RunAsUser != 4242 || got.RunAsGroup != 5151 {
		t.Errorf("NonRoot 4242:5151 %+v", got)
	}
	c.Spec.Security = &v1alpha1.ClassSecurity{Level: v1alpha1.SecurityNonRoot, RunAsUser: ptr(int64(2000))}
	if got := vmSpecOf(t, render(t, c, box(v1alpha1.SandboxSpec{}))); got.RunAsUser != 2000 || got.RunAsGroup != 1000 {
		t.Errorf("runAsUser alone: %+v", got)
	}

	c = agentClass()
	c.Spec.Security = &v1alpha1.ClassSecurity{Level: v1alpha1.SecurityRoot, AddCapabilities: []v1alpha1.Capability{"NET_ADMIN", "SYS_PTRACE"}}
	if got := vmSpecOf(t, render(t, c, box(v1alpha1.SandboxSpec{}))); got.SecurityLevel != "Root" || !slices.Equal(got.AddCapabilities, []string{"NET_ADMIN", "SYS_PTRACE"}) {
		t.Errorf("Root %+v", got)
	}

	p = render(t, dockerClass(), box(v1alpha1.SandboxSpec{}))
	vm = vmSpecOf(t, p)
	if vm.SecurityLevel != "Privileged" || !slices.Equal(vm.ReadyCommand, []string{"boxe-guest-ready"}) || vm.DiskMountPath != "/var/lib/boxe/docker-store" || vm.DiskSizeBytes <= 0 {
		t.Errorf("Privileged %+v", vm)
	}
}

// What a Sandbox may choose, inside its class.
func TestSandboxChoices(t *testing.T) {
	sb := box(v1alpha1.SandboxSpec{Image: "ghcr.io/acme/opencode:1.4", Command: []v1alpha1.CommandArg{"sh", "-c"},
		Args: []v1alpha1.CommandArg{"echo $(HOME) $$"}, Env: []v1alpha1.EnvVar{{Name: "MODEL", Value: "$(SECRET)"}},
		Resources: &v1alpha1.ResourcesMax{Memory: q("2Gi")}})
	p := render(t, agentClass(), sb)
	vm := vmSpecOf(t, p)
	if vm.Image != "ghcr.io/acme/opencode:1.4" || !slices.Equal(vm.Command, []string{"sh", "-c"}) || !slices.Equal(vm.Args, []string{"echo $(HOME) $$"}) {
		t.Errorf("image %s command %v args %v", vm.Image, vm.Command, vm.Args)
	}
	if e := envMap(vm.Env); e["MODEL"] != "$(SECRET)" || e["BOXE_DOCKER"] != "off" {
		t.Errorf("env %v", e)
	}
	m := p.Spec.Containers[0]
	if m.Resources.Limits.Memory().String() != "2Gi" || m.Resources.Limits.Cpu().String() != "1" || vm.MemoryMiB != 2048 || vm.VCPUs != 1 {
		t.Errorf("resources %v vm=%+v", m.Resources.Limits, vm)
	}
	// No choice: the class's defaults.
	p = render(t, agentClass(), box(v1alpha1.SandboxSpec{}))
	vm = vmSpecOf(t, p)
	if vm.Image != "boxe/sandbox-base:dev" || vm.Command != nil || vm.MemoryMiB != 1024 {
		t.Errorf("defaults: %+v", vm)
	}
}

func TestImageAllowed(t *testing.T) {
	img := func(allowed ...v1alpha1.ImagePattern) v1alpha1.ClassImage {
		return v1alpha1.ClassImage{Default: "boxe/sandbox-base:dev", Allowed: allowed}
	}
	for _, tc := range []struct {
		img   v1alpha1.ClassImage
		image string
		want  bool
	}{
		{img(), "boxe/sandbox-base:dev", true},
		{img(), "boxe/sandbox-base:other", false},
		{img(), "python:3.13", false},
		{img("*"), "anything.example/x:1", true},
		{img("*", "x/"), "anything.example/x:1", false},
		{img("ghcr.io/acme/"), "ghcr.io/acme/agent:1", true},
		{img("ghcr.io/acme/"), "ghcr.io/acme/team/agent@sha256:00", true},
		{img("ghcr.io/acme/"), "ghcr.io/acme-evil/agent:1", false},
		{img("ghcr.io/acme/"), "ghcr.io/acme/", false},
		{img("ghcr.io/acme/agent"), "ghcr.io/acme/agent:2", true},
		{img("ghcr.io/acme/agent"), "ghcr.io/acme/agent@sha256:00", true},
		{img("ghcr.io/acme/agent"), "ghcr.io/acme/agent2:1", false},
		{img("python"), "docker.io/library/python:3", false},
		{img("localhost:5000/x"), "localhost:5000/x:1", true},
		{img("localhost:5000/x"), "localhost:5000/y", false},
	} {
		if got := ImageAllowed(tc.img, tc.image); got != tc.want {
			t.Errorf("%v allows %s: %v, want %v", tc.img.Allowed, tc.image, got, tc.want)
		}
	}
}

// A Sandbox outside its class, or a class that is not valid, gets no pod
// and the reason.
func TestRefusals(t *testing.T) {
	locked := agentClass()
	locked.Spec.Image.Allowed = nil
	noMax := agentClass()
	noMax.Spec.Resources.Max = nil
	cases := []struct {
		name   string
		class  *v1alpha1.SandboxClass
		spec   v1alpha1.SandboxSpec
		reason string
		msg    string
	}{
		{"image outside allowed", locked, v1alpha1.SandboxSpec{Image: "python:3.13"}, v1alpha1.ReasonImageNotAllowed, "is not allowed by SandboxClass agent"},
		{"cpu above max", agentClass(), v1alpha1.SandboxSpec{Resources: &v1alpha1.ResourcesMax{CPU: q("5")}}, v1alpha1.ReasonResourcesNotAllowed, "above SandboxClass agent's cpu 4"},
		{"memory above default with no max", noMax, v1alpha1.SandboxSpec{Resources: &v1alpha1.ResourcesMax{Memory: q("2Gi")}}, v1alpha1.ReasonResourcesNotAllowed, "as it sets no max"},
		{"zero memory", agentClass(), v1alpha1.SandboxSpec{Resources: &v1alpha1.ResourcesMax{Memory: q("0")}}, v1alpha1.ReasonResourcesNotAllowed, "above zero"},
		{"env the class sets", agentClass(), v1alpha1.SandboxSpec{Env: []v1alpha1.EnvVar{{Name: "BOXE_DOCKER", Value: "on"}}}, v1alpha1.ReasonEnvNotAllowed, "set by SandboxClass agent"},
		{"env boxe sets", agentClass(), v1alpha1.SandboxSpec{Env: []v1alpha1.EnvVar{{Name: "SSL_CERT_FILE", Value: "/x"}}}, v1alpha1.ReasonEnvNotAllowed, "set by boxe"},
		{"env twice", agentClass(), v1alpha1.SandboxSpec{Env: []v1alpha1.EnvVar{{Name: "A"}, {Name: "A"}}}, v1alpha1.ReasonEnvNotAllowed, "twice"},
	}
	for _, tc := range cases {
		_, r := Render(tc.class, box(tc.spec), settings)
		if r == nil || r.Reason != tc.reason || !strings.Contains(r.Message, tc.msg) {
			t.Errorf("%s: %v, want %s %q", tc.name, r, tc.reason, tc.msg)
		}
	}
	// Down to the default with no max is fine.
	if _, r := Render(noMax, box(v1alpha1.SandboxSpec{Resources: &v1alpha1.ResourcesMax{Memory: q("512Mi")}}), settings); r != nil {
		t.Errorf("less than the default: %v", r)
	}
}

// ValidateClass holds a class to this build's rules even when the API
// server let it through (an older CRD, pruned fields).
func TestValidateClass(t *testing.T) {
	mut := func(f func(*v1alpha1.SandboxClassSpec)) *v1alpha1.SandboxClass {
		c := agentClass()
		f(&c.Spec)
		return c
	}
	cases := map[string]struct {
		c    *v1alpha1.SandboxClass
		want string
	}{
		"star not alone":        {mut(func(s *v1alpha1.SandboxClassSpec) { s.Image.Allowed = []v1alpha1.ImagePattern{"*", "x/"} }), "only entry"},
		"tagged allowed entry":        {mut(func(s *v1alpha1.SandboxClassSpec) { s.Image.Allowed = []v1alpha1.ImagePattern{"x/y:1"} }), "neither a repository"},
		"max below default":           {mut(func(s *v1alpha1.SandboxClassSpec) { s.Resources.Max.CPU = q("500m") }), "below the default"},
		"label outside boxe.ai":       {mut(func(s *v1alpha1.SandboxClassSpec) { s.Labels = map[string]v1alpha1.LabelValue{"app": "x"} }), "must start with boxe.ai/"},
		"label boxe.ai/class":         {mut(func(s *v1alpha1.SandboxClassSpec) { s.Labels = map[string]v1alpha1.LabelValue{"boxe.ai/class": "x"} }), "boxe sets it"},
		"label boxe.ai/sandbox":       {mut(func(s *v1alpha1.SandboxClassSpec) { s.Labels = map[string]v1alpha1.LabelValue{"boxe.ai/sandbox": "x"} }), "boxe sets it"},
		"trust env":                   {mut(func(s *v1alpha1.SandboxClassSpec) { s.Env = []v1alpha1.EnvVar{{Name: "SSL_CERT_FILE"}} }), "boxe sets it"},
		"caps not at Root": {mut(func(s *v1alpha1.SandboxClassSpec) {
			s.Security = &v1alpha1.ClassSecurity{Level: v1alpha1.SecurityPrivileged, AddCapabilities: []v1alpha1.Capability{"NET_ADMIN"}}
		}), "only at level Root"},
		"cap ALL": {mut(func(s *v1alpha1.SandboxClassSpec) {
			s.Security = &v1alpha1.ClassSecurity{Level: v1alpha1.SecurityRoot, AddCapabilities: []v1alpha1.Capability{"ALL"}}
		}), "not a Linux capability"},
		"unknown level":   {mut(func(s *v1alpha1.SandboxClassSpec) { s.Security = &v1alpha1.ClassSecurity{Level: "Host"} }), "not NonRoot"},
		"disk under /dev": {mut(func(s *v1alpha1.SandboxClassSpec) { s.Disk = &v1alpha1.ClassDisk{MountPath: "/dev/x", Size: "1Gi"} }), "under /dev"},
		"disk dot dot": {mut(func(s *v1alpha1.SandboxClassSpec) {
			s.Disk = &v1alpha1.ClassDisk{MountPath: "/a/../etc/boxe", Size: "1Gi"}
		}), ". or .."},
		"selector sandbox-node": {mut(func(s *v1alpha1.SandboxClassSpec) {
			s.Placement = &v1alpha1.ClassPlacement{NodeSelector: map[string]v1alpha1.LabelValue{LabelSandboxNode: "false"}}
		}), "may not set"},
		"wildcard toleration": {mut(func(s *v1alpha1.SandboxClassSpec) {
			s.Placement = &v1alpha1.ClassPlacement{Tolerations: []corev1.Toleration{{Operator: corev1.TolerationOpExists}}}
		}), "wildcard"},
		"uid zero": {mut(func(s *v1alpha1.SandboxClassSpec) { s.Security = &v1alpha1.ClassSecurity{RunAsUser: ptr(int64(0))} }), "0 is root"},
		"gid zero": {mut(func(s *v1alpha1.SandboxClassSpec) { s.Security = &v1alpha1.ClassSecurity{RunAsGroup: ptr(int64(0))} }), "0 is root"},
		"uid too large": {mut(func(s *v1alpha1.SandboxClassSpec) {
			s.Security = &v1alpha1.ClassSecurity{RunAsUser: ptr(int64(1) << 31)}
		}), "must be 1 to"},
		"uid at Root": {mut(func(s *v1alpha1.SandboxClassSpec) {
			s.Security = &v1alpha1.ClassSecurity{Level: v1alpha1.SecurityRoot, RunAsUser: ptr(int64(2000))}
		}), "only at level NonRoot"},
		"gid at Privileged": {mut(func(s *v1alpha1.SandboxClassSpec) {
			s.Security = &v1alpha1.ClassSecurity{Level: v1alpha1.SecurityPrivileged, RunAsGroup: ptr(int64(2000))}
		}), "only at level NonRoot"},
	}
	for name, tc := range cases {
		err := ValidateClass(tc.c, settings)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
		if _, r := Render(tc.c, box(v1alpha1.SandboxSpec{}), settings); r == nil || r.Reason != v1alpha1.ReasonClassNotAccepted {
			t.Errorf("%s: rendered: %v", name, r)
		}
	}
	if err := ValidateClass(dockerClass(), settings); err != nil {
		t.Errorf("docker: %v", err)
	}
}

func TestPodRender(t *testing.T) {
	sb := box(v1alpha1.SandboxSpec{})
	p, ref := Pod(agentClass(), sb, settings)
	if ref != nil {
		t.Fatalf("unexpected refusal: %v", ref)
	}
	if p.Name != sb.Name || p.Namespace != sb.Namespace || !Controls(sb, p) {
		t.Fatalf("pod metadata %s/%s %v", p.Namespace, p.Name, p.OwnerReferences)
	}
	if p.Labels[LabelClass] != "agent" || p.Labels["boxe.ai/profile"] != "coding" || len(p.Annotations) != 1 || p.Annotations[podspec.AnnotationVMSpec] == "" {
		t.Fatalf("pod metadata labels=%v annotations=%v", p.Labels, p.Annotations)
	}
	other := *sb
	other.UID = "other"
	if Controls(&other, p) {
		t.Fatal("another Sandbox controls it")
	}
}
