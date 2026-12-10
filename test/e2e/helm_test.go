//go:build e2e

// The install is Helm release boxe in boxe-system, from this tree's chart
// (deploy/charts/boxe) with deploy/kind/boxe-values.yaml, as make deploy and
// make gate install it (hack/helm-deploy.sh, which applies the chart's crds/
// first, as Flux and Argo CD do). This test holds the live release to that,
// and shows on the cluster that:
//   - the release holds exactly what the chart renders, and owns it, and the
//     cluster's CRDs are the chart's;
//   - upgrading again with the same values changes no workload (the init
//     Jobs are named by their spec, so nothing is replaced);
//   - an upgrade that changes the trust domain is refused before anything
//     is applied: the release revision and boxe-install stay as they were;
//     and the API server refuses a cluster admin's own change to it;
//   - the chart refuses any namespace but boxe-system, against the API server.
package e2e

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

func helmTry(args ...string) (string, error) {
	cmd := exec.Command("helm", append([]string{"--kube-context", dlCtx}, args...)...)
	cmd.Dir = dlRoot
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func helmRun(t *testing.T, args ...string) string {
	t.Helper()
	out, err := helmTry(args...)
	if err != nil {
		t.Fatalf("helm %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

// helmStatus is what helm get metadata reports of a release.
type helmStatus struct {
	Chart    string `json:"chart"`
	Version  string `json:"version"` // the chart's
	Revision int    `json:"revision"`
	Status   string `json:"status"`
}

func helmRelease(t *testing.T, name string) helmStatus {
	t.Helper()
	var s helmStatus
	if err := json.Unmarshal([]byte(helmRun(t, "get", "metadata", name, "-n", dlInstallNS, "-o", "json")), &s); err != nil {
		t.Fatal(err)
	}
	return s
}

// objectKeys is "<kind> <namespace>/<name>" of every document of a manifest.
func objectKeys(t *testing.T, manifest string) []string {
	t.Helper()
	var keys []string
	for _, d := range strings.Split(manifest, "\n---") {
		var m struct {
			Kind     string `json:"kind"`
			Metadata struct {
				Name      string `json:"name"`
				Namespace string `json:"namespace"`
			} `json:"metadata"`
		}
		if err := yaml.Unmarshal([]byte(d), &m); err != nil {
			t.Fatal(err)
		}
		if m.Kind != "" {
			keys = append(keys, m.Kind+" "+m.Metadata.Namespace+"/"+m.Metadata.Name)
		}
	}
	slices.Sort(keys)
	return keys
}

func chartVersion(t *testing.T, chart string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(chartDir, "..", chart, "Chart.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var c struct {
		Version string `json:"version"`
	}
	if err := yaml.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	return c.Version
}

// Disruptive, runs alone: upgrades the Helm release.
func TestHelmRelease(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Fatal("helm 4 is needed: the install is a Helm release")
	}

	t.Run("releases-hold-this-tree", func(t *testing.T) {
		if s := helmRelease(t, "boxe"); s.Status != "deployed" || s.Chart != "boxe" || s.Version != chartVersion(t, "boxe") {
			t.Fatalf("release boxe: status %q, chart %s-%s; want deployed, boxe-%s (make deploy)",
				s.Status, s.Chart, s.Version, chartVersion(t, "boxe"))
		}
		// Each CRD in the cluster is the chart's: no field differs from it.
		entries, err := filepath.Glob(filepath.Join(chartDir, "crds", "*.yaml"))
		if err != nil || len(entries) == 0 {
			t.Fatalf("no CRDs in the chart: %v", err)
		}
		for _, f := range entries {
			if out, err := dlTry("diff", "--server-side", "--field-manager=helm", "-f", f); err != nil {
				t.Errorf("the cluster's CRD differs from %s (make deploy): %v\n%s", filepath.Base(f), err, out)
			}
		}
		// The boxe release's manifest is this tree's render, object for object.
		var renderArgs []string
		if slices.Contains(strings.Fields(dlKubectl(t, "api-versions")), "cilium.io/v2") {
			renderArgs = append(renderArgs, "--api-versions=cilium.io/v2")
		}
		rendered, err := renderInstall(renderArgs...)
		if err != nil {
			t.Fatal(err)
		}
		want := objectKeys(t, string(rendered))
		got := objectKeys(t, helmRun(t, "get", "manifest", "boxe", "-n", dlInstallNS))
		if !slices.Equal(got, want) {
			t.Fatalf("release boxe holds\n%s\nthis tree renders\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
		// And owns them: a cluster-scoped object and namespaced ones.
		for _, o := range [][]string{
			{"validatingadmissionpolicy", "boxe-sandbox-pod", "boxe"},
			{"-n", dlInstallNS, "configmap", "boxe-install", "boxe"},
		} {
			release := o[len(o)-1]
			args := append(append([]string{"get"}, o[:len(o)-1]...), "-o", `jsonpath={.metadata.annotations.meta\.helm\.sh/release-name}`)
			if got := strings.TrimSpace(dlKubectl(t, args...)); got != release {
				t.Errorf("%v: release %q, want %q", o[:len(o)-1], got, release)
			}
		}
	})

	// The flags hack/helm-deploy.sh installs with.
	upgrade := func(extra ...string) (string, error) {
		return helmTry(append(append(append([]string{"upgrade", "boxe", "deploy/charts/boxe", "-n", dlInstallNS}, valuesArgs()...),
			"--server-side=true", "--force-conflicts", "--take-ownership"), extra...)...)
	}
	workloads := func() map[string]string {
		out := dlKubectl(t, "-n", dlInstallNS, "get", "deployments,daemonsets", "-o",
			`jsonpath={range .items[*]}{.kind}/{.metadata.name}={.metadata.generation}{"\n"}{end}`)
		m := map[string]string{}
		for _, l := range strings.Fields(out) {
			k, v, _ := strings.Cut(l, "=")
			m[k] = v
		}
		return m
	}

	t.Run("same-values-upgrade-changes-nothing", func(t *testing.T) {
		// An earlier suite may have re-rendered a workload (it runs alone
		// and restores what it needs): one upgrade puts the chart's spec
		// back, and a second with the same values must change nothing.
		if out, err := upgrade(); err != nil {
			t.Fatalf("upgrade with the same values: %v\n%s", err, out)
		}
		before, rev := workloads(), helmRelease(t, "boxe").Revision
		if out, err := upgrade(); err != nil {
			t.Fatalf("upgrade with the same values: %v\n%s", err, out)
		}
		if got := helmRelease(t, "boxe"); got.Revision != rev+1 || got.Status != "deployed" {
			t.Fatalf("after the upgrade: revision %d %s, want %d deployed", got.Revision, got.Status, rev+1)
		}
		after := workloads()
		for w, gen := range before {
			if after[w] != gen {
				t.Errorf("%s: generation %s, then %s: the upgrade changed its spec", w, gen, after[w])
			}
		}
	})

	t.Run("trust-domain-change-refused", func(t *testing.T) {
		cm := func() string {
			return dlKubectl(t, "-n", dlInstallNS, "get", "configmap", "boxe-install", "-o", "jsonpath={.metadata.uid} {.data}")
		}
		before, rev := cm(), helmRelease(t, "boxe").Revision
		out, err := upgrade("--set", "settings.trustDomain=other.example")
		if err == nil {
			// Put the settings back before failing.
			_, _ = upgrade()
			t.Fatalf("an upgrade changing the trust domain succeeded:\n%s", out)
		}
		if !strings.Contains(out, "settings.trustDomain is fixed at install") {
			t.Errorf("refusal does not name the setting:\n%s", out)
		}
		if got := helmRelease(t, "boxe"); got.Revision != rev || got.Status != "deployed" {
			t.Errorf("after the refused upgrade: revision %d %s, want %d deployed", got.Revision, got.Status, rev)
		}
		if got := cm(); got != before {
			t.Errorf("boxe-install changed:\n%s\n%s", before, got)
		}
		// Past the chart: admission refuses the change itself, to a cluster
		// admin too, and lets the same admin change another setting.
		patch := func(data string) (string, error) {
			return dlTry("-n", dlInstallNS, "patch", "configmap", "boxe-install", "--type=merge", "--dry-run=server", "-p", `{"data":`+data+`}`)
		}
		if out, err := patch(`{"trustDomain":"other.example"}`); err == nil || !strings.Contains(out, "boxe-install-settings") {
			t.Errorf("patching the trust domain: want a refusal by boxe-install-settings, got %v\n%s", err, out)
		}
		if out, err := patch(`{"trustDomain":null}`); err == nil || !strings.Contains(out, "boxe-install-settings") {
			t.Errorf("removing the trust domain: want a refusal by boxe-install-settings, got %v\n%s", err, out)
		}
		if out, err := patch(`{"sandboxRuntimeClasses":"kata-qemu,kata-clh"}`); err != nil {
			t.Errorf("patching sandboxRuntimeClasses (dry run): %v\n%s", err, out)
		}
	})

	t.Run("other-namespace-refused", func(t *testing.T) {
		out, err := helmTry("install", "boxe-elsewhere", "deploy/charts/boxe", "-n", "default", "--dry-run=server")
		if err == nil || !strings.Contains(out, "boxe-system only") {
			t.Errorf("install into default: %v\n%s", err, out)
		}
	})
}
