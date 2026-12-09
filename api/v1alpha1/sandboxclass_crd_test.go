package v1alpha1_test

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"

	"github.com/boxeai/boxe/api/v1alpha1"
	crd "github.com/boxeai/boxe/deploy/charts/boxe/crds"
)

func classCRD(t *testing.T) *apiextensionsv1.CustomResourceDefinition {
	t.Helper()
	var c apiextensionsv1.CustomResourceDefinition
	if err := yaml.UnmarshalStrict(crd.SandboxClasses, &c); err != nil {
		t.Fatal(err)
	}
	if c.Name != "sandboxclasses."+v1alpha1.GroupVersion.Group || len(c.Spec.Versions) != 1 || c.Spec.Versions[0].Name != v1alpha1.GroupVersion.Version {
		t.Fatalf("unexpected CRD %s with %d versions", c.Name, len(c.Spec.Versions))
	}
	return &c
}

// TestSandboxClassCRDNames: kind SandboxClass, cluster-scoped, shortName
// boxclass, category boxe.
func TestSandboxClassCRDNames(t *testing.T) {
	c := classCRD(t)
	n := c.Spec.Names
	if n.Kind != "SandboxClass" || n.Plural != "sandboxclasses" || n.Singular != "sandboxclass" || n.ListKind != "SandboxClassList" {
		t.Fatalf("names %+v", n)
	}
	if !slices.Equal(n.ShortNames, []string{"boxclass"}) || !slices.Equal(n.Categories, []string{"boxe"}) {
		t.Fatalf("shortNames %v, categories %v", n.ShortNames, n.Categories)
	}
	if c.Spec.Scope != apiextensionsv1.ClusterScoped {
		t.Fatalf("scope %s, want Cluster: only admins write classes", c.Spec.Scope)
	}
	if v := c.Spec.Versions[0]; v.Subresources == nil || v.Subresources.Status == nil {
		t.Fatal("status is not a subresource")
	}
}

// sandboxClassFields is every field of the SandboxClass spec and what its
// absence means (the "Required / default" column of
// docs/reference/sandboxclass.md, "spec"). A field added to the class fails
// TestSandboxClassSchemaNoWidening until it is listed here.
var sandboxClassFields = map[string]noWidenField{
	"spec.runtimeClassName":                          {required: true},
	"spec.image":                                     {required: true},
	"spec.image.default":                             {required: true},
	"spec.image.allowed":                             {absent: "only the default image runs; any image needs the explicit [\"*\"]"},
	"spec.resources":                                 {required: true},
	"spec.resources.default":                         {required: true},
	"spec.resources.default.cpu":                     {required: true},
	"spec.resources.default.memory":                  {required: true},
	"spec.resources.max":                             {absent: "the maximum is the default"},
	"spec.resources.max.cpu":                         {absent: "the CPU maximum is the default"},
	"spec.resources.max.memory":                      {absent: "the memory maximum is the default"},
	"spec.labels":                                    {absent: "only boxe.dev/class: fewer policies select the Sandbox, and with none it has no egress"},
	"spec.env":                                       {absent: "nothing is added; grants nothing"},
	"spec.env[].name":                                {required: true},
	"spec.env[].value":                               {absent: "the empty string"},
	"spec.disk":                                      {absent: "no volume"},
	"spec.disk.mountPath":                            {required: true},
	"spec.disk.size":                                 {required: true},
	"spec.security":                                  {absent: "level NonRoot: UID 1000, no capabilities, no privilege escalation"},
	"spec.security.runAsUser":                        {absent: "UID 1000 at level NonRoot; never 0, and refused at the other levels"},
	"spec.security.runAsGroup":                       {absent: "GID 1000 at level NonRoot; never 0, and refused at the other levels"},
	"spec.security.level":                            {absent: "NonRoot"},
	"spec.security.addCapabilities":                  {absent: "the runtime's default set only; there is no drop field"},
	"spec.readyCommand":                              {absent: "no readiness probe; grants nothing"},
	"spec.placement":                                 {absent: "boxe's own node selector and toleration only"},
	"spec.placement.nodeSelector":                    {absent: "boxe's own selector only; each entry narrows"},
	"spec.placement.tolerations":                     {absent: "boxe's own toleration only, so fewer nodes"},
	"spec.placement.tolerations[].key":               {absent: "refused by CEL: every toleration names a key"},
	"spec.placement.tolerations[].operator":          {absent: "Equal"},
	"spec.placement.tolerations[].value":             {absent: "the empty value"},
	"spec.placement.tolerations[].effect":            {absent: "every effect of that one key"},
	"spec.placement.tolerations[].tolerationSeconds": {absent: "tolerated for as long as the taint is there (the toleration was asked for)"},
}

// TestSandboxClassSchemaNoWidening holds the SandboxClass schema to the
// no-widening rule (docs/dev/design-decisions.md, "A field whose absence allows more ships in a new API version"), as TestSandboxSchemaNoWidening does the Sandbox's: every
// field listed with its absent meaning, no defaults, no unknown fields, and
// no selector or other field whose absence matches everything. The two
// maps (labels, nodeSelector) only add.
func TestSandboxClassSchemaNoWidening(t *testing.T) {
	c := classCRD(t)
	root := c.Spec.Versions[0].Schema.OpenAPIV3Schema
	if !slices.Contains(root.Required, "spec") {
		t.Fatal("spec is not required")
	}
	var seen []string
	walkSpec(t, sandboxClassFields, "spec", root.Properties["spec"], &seen)
	for fp := range sandboxClassFields {
		if !slices.Contains(seen, fp) {
			t.Errorf("sandboxClassFields lists %s, which the schema does not have", fp)
		}
	}
	for _, forbidden := range []string{"podTemplate", "template", "securityContext", "drop", "privileged", "annotations", "ports",
		"volumes", "imagePullSecrets", "hostNetwork", "serviceAccountName", "driverConfig", "namespaceSelector", "namespaces", "sandboxSelector"} {
		for _, fp := range seen {
			if strings.EqualFold(fp[strings.LastIndexByte(fp, '.')+1:], forbidden) {
				t.Errorf("class field %s could set %s", fp, forbidden)
			}
		}
	}
	// The capability list is the kernel's, without ALL.
	caps := root.Properties["spec"].Properties["security"].Properties["addCapabilities"].Items.Schema.Enum
	if len(caps) != len(v1alpha1.Capabilities) {
		t.Fatalf("%d capabilities in the schema, %d in the package", len(caps), len(v1alpha1.Capabilities))
	}
	for _, e := range caps {
		if string(e.Raw) == `"ALL"` {
			t.Fatal("ALL is a capability")
		}
	}
}

// TestSandboxClassCRDSchema applies both CRDs to a real kube-apiserver and
// checks the class's CEL rules and the Sandbox's against it (including CEL
// quantity() on the 1.37 floor).
func TestSandboxClassCRDSchema(t *testing.T) {
	if testing.Short() {
		t.Skip("starts a kube-apiserver")
	}
	env := &envtest.Environment{CRDDirectoryPaths: []string{"../../deploy/charts/boxe/crds"}, ErrorIfCRDPathMissing: true}
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		dir, err := envtest.SetupEnvtestDefaultBinaryAssetsDirectory()
		if err != nil {
			t.Fatal(err)
		}
		env.BinaryAssetsDirectory, env.DownloadBinaryAssets, env.DownloadBinaryAssetsVersion = dir, true, "v"+envtestVersion
	}
	cfg, err := env.Start()
	if err != nil {
		t.Fatalf("starting envtest: %v", err)
	}
	t.Cleanup(func() { _ = env.Stop() })
	c, err := client.New(cfg, client.Options{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	const base = "runtimeClassName: kata-qemu, image: {default: 'boxe/sandbox-base:dev'}, resources: {default: {cpu: '1', memory: 1Gi}}"
	create := func(name, spec string) error {
		u := &unstructured.Unstructured{}
		if err := yaml.Unmarshal([]byte("apiVersion: boxe.boxeai.github.io/v1alpha1\nkind: SandboxClass\nmetadata: {name: \""+name+"\"}\nspec: "+spec), &u.Object); err != nil {
			t.Fatal(err)
		}
		return c.Create(ctx, u, client.FieldValidation("Strict"))
	}
	cases := []struct {
		name, obj, spec, reject string
	}{
		{name: "minimal", obj: "minimal", spec: "{" + base + "}"},
		{name: "agent example", obj: "agent", spec: "{runtimeClassName: kata-qemu, image: {default: 'boxe/sandbox-base:dev', allowed: ['*']}, resources: {default: {cpu: '1', memory: 1Gi}, max: {cpu: '4', memory: 8Gi}}, env: [{name: BOXE_DOCKER, value: 'off'}]}"},
		{name: "docker example", obj: "docker", spec: "{runtimeClassName: kata-qemu, image: {default: 'boxe/sandbox-base:dev', allowed: ['*']}, resources: {default: {cpu: '2', memory: 2Gi}, max: {cpu: '8', memory: 16Gi}}, security: {level: Privileged}, disk: {mountPath: /var/lib/boxe/docker-store, size: 20Gi}, readyCommand: [boxe-guest-ready]}"},
		{name: "every field", obj: "every", spec: "{" + base + ", labels: {boxe.dev/profile: coding, boxe.dev/tier: ''}, security: {level: Root, addCapabilities: [NET_ADMIN, SYS_PTRACE]}, placement: {nodeSelector: {pool: agents}, tolerations: [{key: dedicated, operator: Equal, value: agents, effect: NoSchedule}]}}"},
		{name: "allow list", obj: "allow", spec: "{runtimeClassName: kata-qemu, image: {default: 'ghcr.io/acme/agent:1', allowed: ['ghcr.io/acme/', 'docker.io/library/python', 'localhost:5000/x']}, resources: {default: {cpu: 500m, memory: 512Mi}}}"},
		{name: "64 characters", obj: strings.Repeat("a", 64), spec: "{" + base + "}", reject: "at most 63 characters"},
		{name: "dotted name", obj: "a.b", spec: "{" + base + "}", reject: "a DNS label"},
		{name: "no runtime class", obj: "x1", spec: "{image: {default: x}, resources: {default: {cpu: '1', memory: 1Gi}}}", reject: "spec.runtimeClassName: Required value"},
		{name: "no image", obj: "x2", spec: "{runtimeClassName: kata-qemu, resources: {default: {cpu: '1', memory: 1Gi}}}", reject: "spec.image: Required value"},
		{name: "no resources", obj: "x3", spec: "{runtimeClassName: kata-qemu, image: {default: x}}", reject: "spec.resources: Required value"},
		{name: "no memory", obj: "x4", spec: "{runtimeClassName: kata-qemu, image: {default: x}, resources: {default: {cpu: '1'}}}", reject: "spec.resources.default.memory: Required value"},
		{name: "zero cpu", obj: "x5", spec: "{runtimeClassName: kata-qemu, image: {default: x}, resources: {default: {cpu: '0', memory: 1Gi}}}", reject: "cpu must be above zero"},
		{name: "max below default", obj: "x6", spec: "{runtimeClassName: kata-qemu, image: {default: x}, resources: {default: {cpu: '2', memory: 1Gi}, max: {cpu: '1'}}}", reject: "resources.max.cpu must be at least"},
		{name: "memory max below default", obj: "x7", spec: "{runtimeClassName: kata-qemu, image: {default: x}, resources: {default: {cpu: '2', memory: 1Gi}, max: {memory: 512Mi}}}", reject: "resources.max.memory must be at least"},
		{name: "star not alone", obj: "x8", spec: "{runtimeClassName: kata-qemu, image: {default: x, allowed: ['*', 'ghcr.io/']}, resources: {default: {cpu: '1', memory: 1Gi}}}", reject: "must be the only entry"},
		{name: "allowed with a tag", obj: "x9", spec: "{runtimeClassName: kata-qemu, image: {default: x, allowed: ['ghcr.io/acme/agent:1']}, resources: {default: {cpu: '1', memory: 1Gi}}}", reject: "spec.image.allowed[0]"},
		{name: "allowed with a digest", obj: "x10", spec: "{runtimeClassName: kata-qemu, image: {default: x, allowed: ['ghcr.io/acme/agent@sha256:00']}, resources: {default: {cpu: '1', memory: 1Gi}}}", reject: "spec.image.allowed[0]"},
		{name: "label outside boxe.dev", obj: "x11", spec: "{" + base + ", labels: {app: x}}", reject: "must start with boxe.dev/"},
		{name: "label boxe.dev/class", obj: "x12", spec: "{" + base + ", labels: {boxe.dev/class: other}}", reject: "may not be boxe.dev/sandbox, boxe.dev/class or boxe.dev/fenced"},
		{name: "label boxe.dev/sandbox", obj: "x13", spec: "{" + base + ", labels: {boxe.dev/sandbox: someone}}", reject: "may not be boxe.dev/sandbox, boxe.dev/class or boxe.dev/fenced"},
		{name: "label boxe.dev/fenced", obj: "x13b", spec: "{" + base + ", labels: {boxe.dev/fenced: 'false'}}", reject: "may not be boxe.dev/sandbox, boxe.dev/class or boxe.dev/fenced"},
		{name: "bad label value", obj: "x14", spec: "{" + base + ", labels: {boxe.dev/p: 'not a value!'}}", reject: "spec.labels"},
		{name: "ports moved to the Sandbox", obj: "x15", spec: "{" + base + ", ports: [8080]}", reject: `unknown field "spec.ports"`},
		{name: "uid and gid at NonRoot", obj: "x16", spec: "{" + base + ", security: {runAsUser: 4242, runAsGroup: 5151}}"},
		{name: "uid at explicit NonRoot", obj: "x16b", spec: "{" + base + ", security: {level: NonRoot, runAsUser: 2147483647}}"},
		{name: "uid zero", obj: "x16c", spec: "{" + base + ", security: {runAsUser: 0}}", reject: "0 is root"},
		{name: "gid zero", obj: "x16d", spec: "{" + base + ", security: {runAsGroup: 0}}", reject: "0 is root"},
		{name: "uid negative", obj: "x16e", spec: "{" + base + ", security: {runAsUser: -1}}", reject: "0 is root"},
		{name: "uid too large", obj: "x16f", spec: "{" + base + ", security: {runAsUser: 2147483648}}", reject: "0 is root"},
		{name: "uid at Root", obj: "x16g", spec: "{" + base + ", security: {level: Root, runAsUser: 2000}}", reject: "allowed only at level NonRoot"},
		{name: "gid at Privileged", obj: "x16h", spec: "{" + base + ", security: {level: Privileged, runAsGroup: 2000}}", reject: "allowed only at level NonRoot"},
		{name: "capabilities at NonRoot", obj: "x17", spec: "{" + base + ", security: {addCapabilities: [NET_ADMIN]}}", reject: "allowed only at level Root"},
		{name: "capabilities at Privileged", obj: "x18", spec: "{" + base + ", security: {level: Privileged, addCapabilities: [NET_ADMIN]}}", reject: "allowed only at level Root"},
		{name: "capability ALL", obj: "x19", spec: "{" + base + ", security: {level: Root, addCapabilities: [ALL]}}", reject: "spec.security.addCapabilities[0]"},
		{name: "capability with CAP_", obj: "x20", spec: "{" + base + ", security: {level: Root, addCapabilities: [CAP_NET_ADMIN]}}", reject: "spec.security.addCapabilities[0]"},
		{name: "unknown level", obj: "x21", spec: "{" + base + ", security: {level: Host}}", reject: "spec.security.level"},
		{name: "a drop list", obj: "x22", spec: "{" + base + ", security: {level: Root, dropCapabilities: [CHOWN]}}", reject: `unknown field "spec.security.dropCapabilities"`},
		{name: "disk under /etc/boxe", obj: "x23", spec: "{" + base + ", disk: {mountPath: /etc/boxe/trust, size: 1Gi}}", reject: "may not be under /etc/boxe"},
		{name: "disk at /proc", obj: "x24", spec: "{" + base + ", disk: {mountPath: /proc, size: 1Gi}}", reject: "may not be under"},
		{name: "disk at /", obj: "x25", spec: "{" + base + ", disk: {mountPath: /, size: 1Gi}}", reject: "spec.disk.mountPath"},
		{name: "disk with ..", obj: "x26", spec: "{" + base + ", disk: {mountPath: /var/../etc/boxe, size: 1Gi}}", reject: "hold . or .. segments"},
		{name: "disk relative", obj: "x27", spec: "{" + base + ", disk: {mountPath: data, size: 1Gi}}", reject: "spec.disk.mountPath"},
		{name: "disk zero", obj: "x28", spec: "{" + base + ", disk: {mountPath: /data, size: '0'}}", reject: "disk.size must be above zero"},
		{name: "selector on sandbox-node", obj: "x29", spec: "{" + base + ", placement: {nodeSelector: {boxe.dev/sandbox-node: 'false'}}}", reject: "may not set boxe.dev/sandbox-node"},
		{name: "wildcard toleration", obj: "x30", spec: "{" + base + ", placement: {tolerations: [{operator: Exists}]}}", reject: "names a key (no wildcard)"},
		{name: "not-enforcing toleration", obj: "x31", spec: "{" + base + ", placement: {tolerations: [{key: boxe.dev/not-enforcing, operator: Exists}]}}", reject: "boxe.dev/not-enforcing"},
		{name: "pod template", obj: "x32", spec: "{" + base + ", podTemplate: {}}", reject: `unknown field "spec.podTemplate"`},
		{name: "image pull secrets", obj: "x33", spec: "{" + base + ", imagePullSecrets: [{name: x}]}", reject: `unknown field "spec.imagePullSecrets"`},
		{name: "annotations", obj: "x34", spec: "{" + base + ", annotations: {io.katacontainers.config.hypervisor.default_memory: '1'}}", reject: `unknown field "spec.annotations"`},
		{name: "namespaces", obj: "x35", spec: "{" + base + ", namespaces: [a]}", reject: `unknown field "spec.namespaces"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := create(tc.obj, tc.spec)
			switch {
			case tc.reject == "" && err != nil:
				t.Fatalf("refused: %v", err)
			case tc.reject != "" && err == nil:
				t.Fatalf("accepted, want %q", tc.reject)
			case tc.reject != "" && !strings.Contains(err.Error(), tc.reject):
				t.Fatalf("refused with %v, want %q", err, tc.reject)
			}
		})
	}
}
