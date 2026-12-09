package sandboxrender

import (
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/boxeai/boxe/api/v1alpha1"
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
			RuntimeClassName: "kata-qemu",
			Image:            v1alpha1.ClassImage{Default: "boxe/sandbox-base:dev", Allowed: []v1alpha1.ImagePattern{"*"}},
			Resources: v1alpha1.ClassResources{Default: v1alpha1.Resources{CPU: "1", Memory: "1Gi"},
				Max: &v1alpha1.ResourcesMax{CPU: q("4"), Memory: q("8Gi")}},
			Env:    []v1alpha1.EnvVar{{Name: "BOXE_DOCKER", Value: "off"}},
			Labels: map[string]v1alpha1.LabelValue{"boxe.dev/profile": "coding"},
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

func envOf(c corev1.Container) map[string]string {
	m := map[string]string{}
	for _, e := range c.Env {
		m[e.Name] = e.Value
	}
	return m
}

// The node-protecting rules hold at every level, whatever the class says.
func TestFixedRules(t *testing.T) {
	root := agentClass()
	root.Spec.Security = &v1alpha1.ClassSecurity{Level: v1alpha1.SecurityRoot, AddCapabilities: []v1alpha1.Capability{"NET_ADMIN"}}
	placed := agentClass()
	placed.Spec.Placement = &v1alpha1.ClassPlacement{NodeSelector: map[string]v1alpha1.LabelValue{"pool": "agents"},
		Tolerations: []corev1.Toleration{{Key: "dedicated", Operator: corev1.TolerationOpExists}}}
	for _, c := range []*v1alpha1.SandboxClass{agentClass(), root, dockerClass(), placed} {
		p := render(t, c, box(v1alpha1.SandboxSpec{}))
		s := p.Spec
		if s.RuntimeClassName == nil || *s.RuntimeClassName != "kata-qemu" {
			t.Errorf("%s: runtime class %v", c.Name, s.RuntimeClassName)
		}
		if s.AutomountServiceAccountToken == nil || *s.AutomountServiceAccountToken || s.EnableServiceLinks == nil || *s.EnableServiceLinks {
			t.Errorf("%s: token or service links", c.Name)
		}
		if s.HostNetwork || s.HostPID || s.HostIPC || len(p.Annotations) != 0 {
			t.Errorf("%s: host namespaces or annotations", c.Name)
		}
		if s.NodeSelector[LabelSandboxNode] != "true" {
			t.Errorf("%s: node selector %v", c.Name, s.NodeSelector)
		}
		if s.Tolerations[0].Key != LabelSandboxNode || s.Tolerations[0].Operator != corev1.TolerationOpExists {
			t.Errorf("%s: tolerations %v", c.Name, s.Tolerations)
		}
		if len(s.Containers) != 1 || s.Containers[0].Name != ContainerMain || len(s.InitContainers) != 1 || s.InitContainers[0].Name != ContainerForwarder {
			t.Errorf("%s: containers=%v initContainers=%v", c.Name, s.Containers, s.InitContainers)
		}
		fwd := s.InitContainers[0]
		if fwd.RestartPolicy == nil || *fwd.RestartPolicy != corev1.ContainerRestartPolicyAlways ||
			fwd.Image != settings.ForwarderImage || !slices.Equal(fwd.Args, []string{"forwarder"}) ||
			envOf(fwd)["BOXE_EGRESS_ADDR"] != settings.EgressAddr ||
			fwd.SecurityContext == nil || *fwd.SecurityContext.Privileged || *fwd.SecurityContext.RunAsUser != 0 ||
			!*fwd.SecurityContext.ReadOnlyRootFilesystem ||
			!slices.Equal(fwd.SecurityContext.Capabilities.Drop, []corev1.Capability{"ALL"}) ||
			!slices.Equal(fwd.SecurityContext.Capabilities.Add, []corev1.Capability{"NET_ADMIN"}) ||
			fwd.StartupProbe == nil || fwd.StartupProbe.Exec == nil || !slices.Equal(fwd.StartupProbe.Exec.Command, []string{"/app", "forwarder", "ready"}) ||
			fwd.ReadinessProbe == nil || fwd.ReadinessProbe.Exec == nil || !slices.Equal(fwd.ReadinessProbe.Exec.Command, []string{"/app", "forwarder", "ready"}) {
			t.Errorf("%s: bad forwarder sidecar %+v", c.Name, fwd)
		}
		for _, v := range s.Volumes {
			if v.HostPath != nil {
				t.Errorf("%s: hostPath %s", c.Name, v.Name)
			}
			if v.Projected != nil {
				for _, src := range v.Projected.Sources {
					if src.PodCertificate != nil {
						t.Errorf("%s: podCertificate volume %s", c.Name, v.Name)
					}
					if src.ServiceAccountToken != nil {
						if v.Name != VolumeForwarder || src.ServiceAccountToken.Audience != ForwarderAudience ||
							src.ServiceAccountToken.ExpirationSeconds == nil || *src.ServiceAccountToken.ExpirationSeconds > 3600 {
							t.Errorf("%s: unexpected token volume %s: %+v", c.Name, v.Name, src.ServiceAccountToken)
						}
					}
				}
			}
		}
		m := s.Containers[0]
		if !m.Resources.Requests.Cpu().Equal(*m.Resources.Limits.Cpu()) || !m.Resources.Requests.Memory().Equal(*m.Resources.Limits.Memory()) || m.Resources.Limits.Memory().IsZero() {
			t.Errorf("%s: resources %v", c.Name, m.Resources)
		}
		for _, n := range TrustEnv {
			if envOf(m)[n] != TrustBundle {
				t.Errorf("%s: %s not the trust bundle", c.Name, n)
			}
		}
		if m.ReadinessProbe != nil && m.ReadinessProbe.Exec == nil {
			t.Errorf("%s: a non-exec probe", c.Name)
		}
		if p.Labels[LabelClass] != c.Name || p.Labels["boxe.dev/profile"] != "coding" {
			t.Errorf("%s: labels %v", c.Name, p.Labels)
		}
		// The trust bundle comes straight from two ClusterTrustBundles,
		// read-only, with no container before main.
		trust := s.Volumes[0]
		if trust.Name != VolumeTrust || trust.Projected == nil || len(trust.Projected.Sources) != 2 ||
			*trust.Projected.Sources[0].ClusterTrustBundle.SignerName != SignerGuestTrust || trust.Projected.Sources[0].ClusterTrustBundle.Path != "ca-bundle.pem" ||
			*trust.Projected.Sources[1].ClusterTrustBundle.SignerName != SignerEgressMITM || trust.Projected.Sources[1].ClusterTrustBundle.Path != "boxe-mitm.pem" {
			t.Errorf("%s: trust volume %+v", c.Name, trust)
		}
		if mnt := m.VolumeMounts[0]; mnt.Name != VolumeTrust || mnt.MountPath != TrustDir || !mnt.ReadOnly || mnt.SubPath != "" {
			t.Errorf("%s: trust mount %+v", c.Name, mnt)
		}
	}
	p := render(t, placed, box(v1alpha1.SandboxSpec{}))
	if p.Spec.NodeSelector["pool"] != "agents" || len(p.Spec.Tolerations) != 2 {
		t.Errorf("placement %v %v", p.Spec.NodeSelector, p.Spec.Tolerations)
	}
}

// One pod shape per level.
func TestSecurityLevels(t *testing.T) {
	p := render(t, agentClass(), box(v1alpha1.SandboxSpec{}))
	sc, psc := p.Spec.Containers[0].SecurityContext, p.Spec.SecurityContext
	if *sc.RunAsUser != 1000 || *sc.RunAsGroup != 1000 || !*sc.RunAsNonRoot || *sc.AllowPrivilegeEscalation || *sc.Privileged ||
		!slices.Equal(sc.Capabilities.Drop, []corev1.Capability{"ALL"}) || len(sc.Capabilities.Add) != 0 ||
		sc.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault {
		t.Errorf("NonRoot main %+v", sc)
	}
	if psc == nil || *psc.FSGroup != 1000 || *psc.RunAsUser != 1000 || !*psc.RunAsNonRoot {
		t.Errorf("NonRoot pod %+v", psc)
	}
	// Absent security is NonRoot, as is an empty level.
	c := agentClass()
	c.Spec.Security = &v1alpha1.ClassSecurity{}
	if got := render(t, c, box(v1alpha1.SandboxSpec{})).Spec.Containers[0].SecurityContext; *got.RunAsUser != 1000 {
		t.Errorf("empty level: %+v", got)
	}

	// The class's own UID and GID, still without capabilities; one
	// set alone leaves the other at 1000.
	c = agentClass()
	c.Spec.Security = &v1alpha1.ClassSecurity{RunAsUser: ptr(int64(4242)), RunAsGroup: ptr(int64(5151))}
	p = render(t, c, box(v1alpha1.SandboxSpec{}))
	sc, psc = p.Spec.Containers[0].SecurityContext, p.Spec.SecurityContext
	if *sc.RunAsUser != 4242 || *sc.RunAsGroup != 5151 || !*sc.RunAsNonRoot || *sc.AllowPrivilegeEscalation || *sc.Privileged ||
		!slices.Equal(sc.Capabilities.Drop, []corev1.Capability{"ALL"}) || len(sc.Capabilities.Add) != 0 {
		t.Errorf("NonRoot 4242:5151 main %+v", sc)
	}
	if *psc.RunAsUser != 4242 || *psc.RunAsGroup != 5151 || *psc.FSGroup != 5151 || !*psc.RunAsNonRoot {
		t.Errorf("NonRoot 4242:5151 pod %+v", psc)
	}
	c.Spec.Security = &v1alpha1.ClassSecurity{Level: v1alpha1.SecurityNonRoot, RunAsUser: ptr(int64(2000))}
	if sc := render(t, c, box(v1alpha1.SandboxSpec{})).Spec.Containers[0].SecurityContext; *sc.RunAsUser != 2000 || *sc.RunAsGroup != 1000 {
		t.Errorf("runAsUser alone: %+v", sc)
	}

	c = agentClass()
	c.Spec.Security = &v1alpha1.ClassSecurity{Level: v1alpha1.SecurityRoot, AddCapabilities: []v1alpha1.Capability{"NET_ADMIN", "SYS_PTRACE"}}
	p = render(t, c, box(v1alpha1.SandboxSpec{}))
	sc = p.Spec.Containers[0].SecurityContext
	if *sc.RunAsUser != 0 || *sc.Privileged || sc.Capabilities.Drop != nil || !slices.Equal(sc.Capabilities.Add, []corev1.Capability{"NET_ADMIN", "SYS_PTRACE"}) ||
		sc.SeccompProfile.Type != corev1.SeccompProfileTypeRuntimeDefault || p.Spec.SecurityContext != nil {
		t.Errorf("Root %+v", sc)
	}
	c.Spec.Security.AddCapabilities = nil
	if sc := render(t, c, box(v1alpha1.SandboxSpec{})).Spec.Containers[0].SecurityContext; sc.Capabilities != nil {
		t.Errorf("Root without additions: %+v", sc.Capabilities)
	}

	p = render(t, dockerClass(), box(v1alpha1.SandboxSpec{}))
	sc = p.Spec.Containers[0].SecurityContext
	if !*sc.Privileged || *sc.RunAsUser != 0 || sc.SeccompProfile.Type != corev1.SeccompProfileTypeUnconfined {
		t.Errorf("Privileged %+v", sc)
	}
	m := p.Spec.Containers[0]
	if m.ReadinessProbe == nil || !slices.Equal(m.ReadinessProbe.Exec.Command, []string{"boxe-guest-ready"}) {
		t.Errorf("probe %+v", m.ReadinessProbe)
	}
	found := false
	for _, vm := range m.VolumeMounts {
		found = found || (vm.Name == VolumeDisk && vm.MountPath == "/var/lib/boxe/docker-store")
	}
	if !found {
		t.Errorf("no disk mount: %v", m.VolumeMounts)
	}
}

// What a Sandbox may choose, inside its class.
func TestSandboxChoices(t *testing.T) {
	sb := box(v1alpha1.SandboxSpec{Image: "ghcr.io/acme/opencode:1.4", Command: []v1alpha1.CommandArg{"sh", "-c"},
		Args: []v1alpha1.CommandArg{"echo $(HOME) $$"}, Env: []v1alpha1.EnvVar{{Name: "MODEL", Value: "$(SECRET)"}},
		Resources: &v1alpha1.ResourcesMax{Memory: q("2Gi")}})
	m := render(t, agentClass(), sb).Spec.Containers[0]
	if m.Image != "ghcr.io/acme/opencode:1.4" || !slices.Equal(m.Command, []string{"sh", "-c"}) || !slices.Equal(m.Args, []string{"echo $$(HOME) $$$$"}) {
		t.Errorf("image %s command %v args %v", m.Image, m.Command, m.Args)
	}
	if e := envOf(m); e["MODEL"] != "$$(SECRET)" || e["BOXE_DOCKER"] != "off" {
		t.Errorf("env %v", e)
	}
	if m.Resources.Limits.Memory().String() != "2Gi" || m.Resources.Limits.Cpu().String() != "1" {
		t.Errorf("resources %v", m.Resources.Limits)
	}
	if len(m.Ports) != 0 {
		t.Errorf("unexpected ports %v", m.Ports)
	}
	// No choice: the class's defaults.
	m = render(t, agentClass(), box(v1alpha1.SandboxSpec{})).Spec.Containers[0]
	if m.Image != "boxe/sandbox-base:dev" || m.Command != nil || m.Resources.Limits.Memory().String() != "1Gi" || m.Ports != nil {
		t.Errorf("defaults: %s %v %v %v", m.Image, m.Command, m.Resources.Limits, m.Ports)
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
		"runtime class not installed": {mut(func(s *v1alpha1.SandboxClassSpec) { s.RuntimeClassName = "runc" }), "not one of the install's"},
		"star not alone":              {mut(func(s *v1alpha1.SandboxClassSpec) { s.Image.Allowed = []v1alpha1.ImagePattern{"*", "x/"} }), "only entry"},
		"tagged allowed entry":        {mut(func(s *v1alpha1.SandboxClassSpec) { s.Image.Allowed = []v1alpha1.ImagePattern{"x/y:1"} }), "neither a repository"},
		"max below default":           {mut(func(s *v1alpha1.SandboxClassSpec) { s.Resources.Max.CPU = q("500m") }), "below the default"},
		"label outside boxe.dev":      {mut(func(s *v1alpha1.SandboxClassSpec) { s.Labels = map[string]v1alpha1.LabelValue{"app": "x"} }), "must start with boxe.dev/"},
		"label boxe.dev/class":        {mut(func(s *v1alpha1.SandboxClassSpec) { s.Labels = map[string]v1alpha1.LabelValue{"boxe.dev/class": "x"} }), "boxe sets it"},
		"label boxe.dev/sandbox":      {mut(func(s *v1alpha1.SandboxClassSpec) { s.Labels = map[string]v1alpha1.LabelValue{"boxe.dev/sandbox": "x"} }), "boxe sets it"},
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

func TestBackendObjects(t *testing.T) {
	sb := box(v1alpha1.SandboxSpec{})
	tm, err := Template(sb, render(t, agentClass(), sb))
	if err != nil {
		t.Fatal(err)
	}
	if tm.GetName() != "boxe-11111111-2222-3333-4444-555555555555" || len(tm.GetName()) != 41 || tm.GetNamespace() != "research" || !Controls(sb, tm) {
		t.Fatalf("template %s %v", tm.GetName(), tm.GetOwnerReferences())
	}
	if len(tm.GetLabels()) != 0 || len(tm.GetAnnotations()) != 0 {
		t.Fatalf("template metadata %v %v", tm.GetLabels(), tm.GetAnnotations())
	}
	pool := WarmPool(sb)
	spec := pool.Object["spec"].(map[string]any)
	if spec["replicas"] != int64(0) || !Controls(sb, pool) {
		t.Fatalf("pool %v", pool.Object)
	}
	other := *sb
	other.UID = "other"
	if Controls(&other, tm) {
		t.Fatal("another Sandbox controls it")
	}
}
