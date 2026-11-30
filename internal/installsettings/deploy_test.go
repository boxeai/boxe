package installsettings

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/yaml"

	"github.com/samueltorres/boxe/internal/policy"
)

const deployDir = "../../deploy/boxe"

type doc struct {
	file string
	m    map[string]any
}

func manifests(t *testing.T) []doc {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(deployDir, "*.yaml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no manifests: %v", err)
	}
	var out []doc
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range strings.Split(string(b), "\n---\n") {
			var m map[string]any
			if err := yaml.Unmarshal([]byte(d), &m); err != nil {
				t.Fatalf("%s: %v", f, err)
			}
			if m != nil {
				out = append(out, doc{filepath.Base(f), m})
			}
		}
	}
	return out
}

func at(v any, path ...string) any {
	for _, p := range path {
		m, _ := v.(map[string]any)
		v = m[p]
	}
	return v
}

// published is the ConfigMap as deploy/boxe/namespace.yaml writes it.
func published(t *testing.T) (*corev1.ConfigMap, Settings) {
	t.Helper()
	for _, d := range manifests(t) {
		if d.m["kind"] != "ConfigMap" || at(d.m, "metadata", "name") != Name {
			continue
		}
		if d.file != "namespace.yaml" || at(d.m, "metadata", "namespace") != Namespace {
			t.Fatalf("%s/%s is in %s, namespace %v: want namespace.yaml (applied first), %s", Namespace, Name, d.file, at(d.m, "metadata", "namespace"), Namespace)
		}
		b, _ := yaml.Marshal(d.m)
		cm := &corev1.ConfigMap{}
		if err := yaml.UnmarshalStrict(b, cm); err != nil {
			t.Fatal(err)
		}
		s, err := FromConfigMap(cm)
		if err != nil {
			t.Fatal(err)
		}
		return cm, s
	}
	t.Fatalf("no ConfigMap %s/%s under deploy/boxe", Namespace, Name)
	return nil, Settings{}
}

// TestPublishedSettings: the ConfigMap is valid, immutable, and holds this
// build's defaults (the values every flag defaulted to before P5.6).
func TestPublishedSettings(t *testing.T) {
	cm, s := published(t)
	if cm.Immutable == nil || !*cm.Immutable {
		t.Error("the ConfigMap is not immutable: an edit would reach only the pods that restart")
	}
	if s.TrustDomain != "boxe.local" || s.IngressDomain != policy.DefaultIngressDomain || s.IngressAudience != policy.DefaultIngressAudience || s.SandboxRuntimeClasses != "kata-qemu" || s.SandboxInitImage != "localhost:5001/boxe/sandbox-base:dev" {
		t.Errorf("settings %+v, want this build's defaults", s)
	}
	// The registry holds the bundled providers, each pinned to its own
	// service account and serving exactly its RPCs (D90, D93).
	ps, err := s.Providers()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"k8s.boxe.dev": "boxe-credprovider-k8s.boxe-system.svc:9443 spiffe://boxe.local/ns/boxe-system/sa/boxe-credprovider-k8s [FetchSecret FetchAWSCredentials]",
		"aws.boxe.dev": "boxe-credprovider-aws.boxe-system.svc:9443 spiffe://boxe.local/ns/boxe-system/sa/boxe-credprovider-aws [FetchAWSCredentials]",
	}
	if len(ps) != len(want) {
		t.Errorf("registry %+v, want the two bundled providers", ps)
	}
	for _, p := range ps {
		if got := fmt.Sprintf("%s %s %v", p.Address, p.SPIFFEID, p.RPCs); got != want[p.Name] {
			t.Errorf("provider %s: %s, want %s", p.Name, got, want[p.Name])
		}
	}
}

// TestSettingsReadableByAnyone: every authenticated user may get that one
// ConfigMap, and the binding grants nothing else.
func TestSettingsReadableByAnyone(t *testing.T) {
	var roles, bindings []map[string]any
	for _, d := range manifests(t) {
		if at(d.m, "metadata", "namespace") != Namespace && d.m["kind"] != "ClusterRoleBinding" {
			continue
		}
		switch d.m["kind"] {
		case "Role":
			roles = append(roles, d.m)
		case "RoleBinding", "ClusterRoleBinding":
			bindings = append(bindings, d.m)
		}
	}
	var role string
	for _, b := range bindings {
		// P8.4: every authenticated user may also read SandboxClasses,
		// and nothing else, through one ClusterRole.
		if b["kind"] == "ClusterRoleBinding" && at(b, "metadata", "name") == "boxe-sandboxclass-reader" {
			classReader(t, at(b, "roleRef", "name"))
			continue
		}
		for _, s := range at(b, "subjects").([]any) {
			if at(s, "kind") == "Group" && at(s, "name") == "system:authenticated" {
				if b["kind"] != "RoleBinding" || role != "" || at(b, "roleRef", "kind") != "Role" {
					t.Fatalf("system:authenticated is bound by %v %v to %v", b["kind"], at(b, "metadata", "name"), at(b, "roleRef"))
				}
				role = at(b, "roleRef", "name").(string)
			}
		}
	}
	if role == "" {
		t.Fatal("no RoleBinding gives system:authenticated the settings")
	}
	for _, r := range roles {
		if at(r, "metadata", "name") != role {
			continue
		}
		rules := at(r, "rules").([]any)
		if len(rules) != 1 {
			t.Fatalf("role %s has %d rules, want one", role, len(rules))
		}
		b, _ := yaml.Marshal(rules[0])
		want := "apiGroups:\n- \"\"\nresourceNames:\n- " + Name + "\nresources:\n- configmaps\nverbs:\n- get\n"
		if string(b) != want {
			t.Errorf("role %s grants\n%s\nwant\n%s", role, b, want)
		}
		return
	}
	t.Fatalf("role %s not found", role)
}

// settingFlags are the flags that take a published setting, and the
// environment variable each must be given from.
var settingFlags = map[string]string{
	"trust-domain":            EnvTrustDomain,
	"ingress-domain":          EnvIngressDomain,
	"ingress-audience":        EnvIngressAudience,
	"token-audience":          EnvIngressAudience,
	"sandbox-runtime-classes": EnvSandboxRuntimeClasses,
	// P5.9: the provider registry, read by the gateway.
	"credential-providers": EnvCredentialProviders,
	// P8.4: the trust init image and the RuntimeClasses, read by the
	// Sandbox renderer in boxe-controller.
	"sandbox-init-image": EnvSandboxInitImage,
}

var flagRE = regexp.MustCompile(`^--?([a-z-]+)=(.*)$`)

// required lists, for each image and subcommand (its first argument, or ""
// when it takes none), the setting flags its process reads. A component
// left to a flag's default would not follow the ConfigMap.
var required = map[string][]string{
	"boxe/boxe-controller:dev run":        {"trust-domain", "ingress-domain", "ingress-audience", "sandbox-runtime-classes", "sandbox-init-image"},
	"boxe/boxe-extproc:dev run":           {"trust-domain", "ingress-domain", "ingress-audience", "credential-providers"},
	"boxe/boxe-certminter:dev run":        {"trust-domain"},
	"boxe/boxe-credprovider-aws:dev run":  {"trust-domain"},
	"boxe/boxe-credprovider-k8s:dev run":  {"trust-domain"},
	"boxe/boxe-identity:dev run":          {"trust-domain", "sandbox-runtime-classes"},
	"boxe/boxe-podcert:dev run":           {"trust-domain"},
	"boxe/boxe-node:dev ":                 {"trust-domain", "ingress-domain", "ingress-audience", "sandbox-runtime-classes"},
	"boxe/boxe-ingress-extproc:dev init":  {"ingress-domain"},
	"boxe/boxe-ingress-extproc:dev run":   {"trust-domain", "ingress-domain", "token-audience"},
	"boxe/boxe-ingress-extproc:dev certs": {"trust-domain", "ingress-domain"},
	"boxe/boxe-identity:dev init":         nil,
	"boxe/boxe-podcert:dev init":          nil,
	"boxe/boxe-certminter:dev init":       nil,
}

// TestInstallSettingsSourced (P5.6): every boxe component that takes the
// trust domain, the ingress domain or the ingress audience is given it from
// the published ConfigMap and nowhere else: each such flag is
// $(BOXE_...) with that variable from boxe-install's key, required (not
// optional), and every process that reads one sets it.
func TestInstallSettingsSourced(t *testing.T) {
	seen := map[string]bool{}
	for _, d := range manifests(t) {
		var spec any
		switch d.m["kind"] {
		case "Deployment", "DaemonSet", "Job", "StatefulSet":
			spec = at(d.m, "spec", "template", "spec")
		default:
			continue
		}
		if ns := at(d.m, "metadata", "namespace"); ns != Namespace {
			t.Errorf("%s: %v %v in namespace %v: configMapKeyRef reads its own namespace", d.file, d.m["kind"], at(d.m, "metadata", "name"), ns)
		}
		var containers []any
		for _, k := range []string{"initContainers", "containers"} {
			if cs, ok := at(spec, k).([]any); ok {
				containers = append(containers, cs...)
			}
		}
		for _, c := range containers {
			name := at(c, "name")
			image, _ := at(c, "image").(string)
			// The kind build's registry (Q213); required names images without it.
			image = strings.TrimPrefix(image, "localhost:5001/")
			var args []string
			if as, ok := at(c, "args").([]any); ok {
				for _, a := range as {
					args = append(args, a.(string))
				}
			}
			env := map[string]any{}
			if es, ok := at(c, "env").([]any); ok {
				for _, e := range es {
					env[at(e, "name").(string)] = e
				}
			}
			where := d.file + " " + name.(string)
			set := map[string]bool{}
			for _, a := range args {
				m := flagRE.FindStringSubmatch(a)
				if m == nil {
					continue
				}
				envName, ok := settingFlags[m[1]]
				if !ok {
					continue
				}
				set[m[1]] = true
				if m[2] != "$("+envName+")" {
					t.Errorf("%s: %s, want $(%s) from %s", where, a, envName, Name)
					continue
				}
				e := env[envName]
				ref := at(e, "valueFrom", "configMapKeyRef")
				if ref == nil || at(ref, "name") != Name || at(ref, "key") != EnvKeys[envName] || at(ref, "optional") == true {
					t.Errorf("%s: %s is not from ConfigMap %s key %s (required): %v", where, envName, Name, EnvKeys[envName], e)
				}
			}
			if !strings.HasPrefix(image, "boxe/") {
				continue
			}
			sub := ""
			if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
				sub = args[0]
			}
			key := image + " " + sub
			want, known := required[key]
			if !known {
				t.Errorf("%s: %q is not in required: list the setting flags it reads", where, key)
				continue
			}
			seen[key] = true
			for _, f := range want {
				if !set[f] {
					t.Errorf("%s: does not set --%s, so it would not follow %s", where, f, Name)
				}
			}
		}
	}
	for _, k := range []string{"boxe/boxe-controller:dev run", "boxe/boxe-extproc:dev run", "boxe/boxe-node:dev ", "boxe/boxe-ingress-extproc:dev run"} {
		if !seen[k] {
			t.Errorf("no manifest runs %s", k)
		}
	}
}

// TestRequiredCoversBinaries: every binary that registers a setting flag
// is listed in required with it, so a new flag of that kind cannot be left
// to its default.
func TestRequiredCoversBinaries(t *testing.T) {
	dirs, err := filepath.Glob("../../cmd/*")
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range dirs {
		bin := filepath.Base(dir)
		if bin == "boxectl" {
			continue
		}
		files, _ := filepath.Glob(filepath.Join(dir, "*.go"))
		var src strings.Builder
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			src.Write(b)
		}
		listed := map[string]bool{}
		for k, fs := range required {
			if strings.HasPrefix(k, "boxe/"+bin+":dev ") {
				for _, f := range fs {
					listed[f] = true
				}
			}
		}
		for f := range settingFlags {
			if strings.Contains(src.String(), `"`+f+`"`) && !listed[f] {
				t.Errorf("cmd/%s registers --%s but no entry of required lists it", bin, f)
			}
		}
	}
}

var spiffeRE = regexp.MustCompile(`spiffe://([a-z0-9._-]+)/`)

// TestEnvoyTrustDomain: the Envoy configurations (ConfigMap data, which
// cannot read an environment variable) name SPIFFE IDs only under the
// published trust domain.
func TestEnvoyTrustDomain(t *testing.T) {
	_, s := published(t)
	n := 0
	for _, d := range manifests(t) {
		if d.m["kind"] != "ConfigMap" {
			continue
		}
		data, _ := d.m["data"].(map[string]any)
		for k, v := range data {
			str, _ := v.(string)
			for _, line := range strings.Split(str, "\n") {
				if strings.HasPrefix(strings.TrimSpace(line), "#") {
					continue
				}
				for _, m := range spiffeRE.FindAllStringSubmatch(line, -1) {
					n++
					if m[1] != s.TrustDomain {
						t.Errorf("%s %v %s: %s, want trust domain %s", d.file, at(d.m, "metadata", "name"), k, m[0], s.TrustDomain)
					}
				}
			}
		}
	}
	if n == 0 {
		t.Error("no SPIFFE ID in any ConfigMap: the check checks nothing")
	}
}

// classReader holds ClusterRole name to read access on SandboxClasses only.
func classReader(t *testing.T, name any) {
	t.Helper()
	for _, d := range manifests(t) {
		if d.m["kind"] != "ClusterRole" || at(d.m, "metadata", "name") != name {
			continue
		}
		b, _ := yaml.Marshal(at(d.m, "rules"))
		want := "- apiGroups:\n  - boxe.samueltorres.github.io\n  resources:\n  - sandboxclasses\n  verbs:\n  - get\n  - list\n  - watch\n"
		if string(b) != want {
			t.Errorf("ClusterRole %v grants\n%s\nwant\n%s", name, b, want)
		}
		return
	}
	t.Errorf("ClusterRole %v not found", name)
}
