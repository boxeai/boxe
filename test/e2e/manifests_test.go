//go:build e2e

package e2e

import (
	"os"
	"os/exec"
	"path/filepath"
	"sync"
)

// chartDir is the boxe chart, and kindValues the values make deploy installs
// it with.
var (
	chartDir   = filepath.Join(dlRoot, "deploy", "charts", "boxe")
	kindValues = filepath.Join(dlRoot, "deploy", "kind", "boxe-values.yaml")
)

// renderInstall is helm template of the chart as make deploy installs it
// (with the cluster's timings, valuesArgs), with extra arguments
// (--show-only ...).
func renderInstall(args ...string) ([]byte, error) {
	cmd := exec.Command("helm", append(append([]string{"template", "boxe", chartDir, "--namespace", dlInstallNS}, valuesArgs()...), args...)...)
	cmd.Dir = dlRoot
	cmd.Stderr = os.Stderr
	return cmd.Output()
}

// manifestDir holds the rendered templates installManifest writes, one
// directory per test process.
var manifestDir = sync.OnceValue(func() string {
	d, err := os.MkdirTemp("", "boxe-e2e-manifests-")
	if err != nil {
		panic(err)
	}
	return d
})

// installManifest writes one template of the boxe chart, rendered as make
// deploy installs it, to a file and returns its path, for a test that
// changes an installed object and puts it back with kubectl apply -f. It is
// safe in cleanup functions.
func installManifest(name string) string {
	b, err := renderInstall("--show-only", "templates/"+name)
	if err != nil {
		panic("helm template --show-only templates/" + name + ": " + err.Error())
	}
	p := filepath.Join(manifestDir(), name)
	if err := os.WriteFile(p, b, 0o644); err != nil {
		panic(err)
	}
	return p
}

// crdPath is the path of one generated CRD (the boxe chart's crds/), by file
// name.
func crdPath(name string) string { return filepath.Join(chartDir, "crds", name) }
