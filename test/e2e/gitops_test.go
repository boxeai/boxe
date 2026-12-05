//go:build e2e

// TestGitOps installs and upgrades boxe through Flux and through Argo CD,
// with the settings docs/install.md gives for each, and shows on the
// cluster that:
//   - Flux, with a HelmRelease setting install.crds and upgrade.crds to
//     CreateReplace, installs the chart and replaces the cluster's CRDs with
//     the chart's, then upgrades it: the new chart version's CRDs and a
//     changed value both reach the cluster. With drift detection on, Flux
//     finds no drift after either;
//   - Argo CD, with an Application syncing server-side (ServerSideApply,
//     ServerSideDiff), syncs the chart and the CRDs, then the upgrade, and
//     after each the Application is Synced and Healthy, and still Synced
//     after hard refreshes two minutes apart: nothing in the chart keeps it
//     OutOfSync. A sync that changes an install setting fails at
//     boxe-install, and changes no other object (Argo CD renders without a
//     cluster, so the chart's lookup-based settings guard cannot run).
//
// The chart is a singleton (namespace boxe-system only, cluster-scoped
// objects), so each tool takes over the cluster's live install rather than
// installing a second one: the test forgets the Helm release boxe (its
// storage, not its objects), the tool installs over the objects with the
// values the cluster was installed with, and at the end the test hands the
// install back to Helm with hack/helm-deploy.sh, as make deploy installs
// it, and removes the labels and annotations the tool left on the objects.
// Nothing a component reads changes, so no component restarts.
//
// The charts come from a Helm repository served inside the cluster
// (test/e2e/chartrepo, image e2e-chartrepo): this tree's chart packaged as
// 0.1.0-e2e.1 and 0.1.0-e2e.2, whose CRDs carry the annotation
// e2e.boxe.dev/chart "1" and "2", so the test sees which version's CRDs the
// cluster holds. Flux and Argo CD are installed for the suite from the pinned
// releases in deploy/flux and deploy/argocd (hack/flux-up.sh,
// hack/argocd-up.sh; their images are pulled from ghcr.io, quay.io and
// public.ecr.aws) and removed after it.
package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"sigs.k8s.io/yaml"
)

const (
	goNS      = "boxe-e2e-gitops"
	goRepoURL = "http://e2e-chartrepo." + goNS + ".svc.cluster.local:8080"
	goV1      = "0.1.0-e2e.1"
	goV2      = "0.1.0-e2e.2"
	goCRDMark = "e2e.boxe.dev/chart"
	// The default rotation schedule, "* * * * *", spelt differently: the
	// upgrade's value change, which changes nothing the CronJob does.
	goSchedule = "*/1 * * * *"
	goArgoNS   = "argocd"
	goApp      = "boxe-e2e-gitops"
	goHR       = "helmreleases.helm.toolkit.fluxcd.io"
	goAppRes   = "applications.argoproj.io"
)

// What each tool leaves on the objects it applied, removed on hand-back.
var (
	goFluxLabels   = []string{"helm.toolkit.fluxcd.io/name", "helm.toolkit.fluxcd.io/namespace"}
	goArgoAnnots   = []string{"argocd.argoproj.io/tracking-id"}
	goUpgradeValue = map[string]any{"ca": map[string]any{"rotateSchedule": goSchedule}}
)

func goApply(t *testing.T, manifest string, args ...string) {
	t.Helper()
	cmd := exec.Command("kubectl", append([]string{"--context", dlCtx, "apply", "-f", "-"}, args...)...)
	cmd.Dir = dlRoot
	cmd.Stdin = strings.NewReader(manifest)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("kubectl apply: %v\n%s", err, out)
	}
}

// goScript runs a hack/ script against the cluster.
func goScript(script string, args ...string) (string, error) {
	cmd := exec.Command(filepath.Join(dlRoot, "hack", script), args...)
	cmd.Dir = dlRoot
	cmd.Env = append(os.Environ(), "CTX="+dlCtx)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// goMerge merges src into dst, as Helm merges values files.
func goMerge(dst, src map[string]any) {
	for k, v := range src {
		if sm, ok := v.(map[string]any); ok {
			if dm, ok := dst[k].(map[string]any); ok {
				goMerge(dm, sm)
				continue
			}
		}
		dst[k] = v
	}
}

// goValues are the values the cluster's release was installed with
// (valuesArgs), with extra values merged over them.
func goValues(t *testing.T, extra ...map[string]any) map[string]any {
	t.Helper()
	vals := map[string]any{}
	args := valuesArgs()
	for i := 1; i < len(args); i += 2 {
		b, err := os.ReadFile(args[i])
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := yaml.Unmarshal(b, &m); err != nil {
			t.Fatalf("%s: %v", args[i], err)
		}
		goMerge(vals, m)
	}
	for _, e := range extra {
		// A copy, so the merge leaves the caller's map alone.
		b, _ := json.Marshal(e)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		goMerge(vals, m)
	}
	return vals
}

// goCharts packages this tree's chart as goV1 and goV2, each version's CRDs
// annotated with its number, and indexes them as a Helm repository.
func goCharts(t *testing.T) string {
	t.Helper()
	out := t.TempDir()
	for i, v := range []string{goV1, goV2} {
		src := filepath.Join(t.TempDir(), "boxe")
		if err := os.CopyFS(src, os.DirFS(chartDir)); err != nil {
			t.Fatal(err)
		}
		crds, err := filepath.Glob(filepath.Join(src, "crds", "*.yaml"))
		if err != nil || len(crds) == 0 {
			t.Fatalf("no CRDs in the chart: %v", err)
		}
		for _, f := range crds {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			const at = "\nmetadata:\n  annotations:\n"
			if !strings.Contains(string(b), at) {
				t.Fatalf("%s: no metadata.annotations to mark", filepath.Base(f))
			}
			s := strings.Replace(string(b), at, at+fmt.Sprintf("    %s: %q\n", goCRDMark, fmt.Sprint(i+1)), 1)
			if err := os.WriteFile(f, []byte(s), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		cpRun(t, "helm", "package", src, "--version", v, "--destination", out)
	}
	cpRun(t, "helm", "repo", "index", out)
	return out
}

// goCRDNames are the names of the chart's CRDs.
func goCRDNames(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(chartDir, "crds", "*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var m struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
		}
		if err := yaml.Unmarshal(b, &m); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		names = append(names, m.Metadata.Name)
	}
	return names
}

// goCRDsAt checks that every CRD in the cluster is the given chart
// version's.
func goCRDsAt(t *testing.T, mark string) {
	t.Helper()
	for _, n := range goCRDNames(t) {
		got := strings.TrimSpace(dlKubectl(t, "get", "crd", n, "-o", `jsonpath={.metadata.annotations.e2e\.boxe\.dev/chart}`))
		if got != mark {
			t.Errorf("CRD %s: %s %q, want %q: the chart's CRDs were not applied", n, goCRDMark, got, mark)
		}
	}
}

func goRotateSchedule(t *testing.T) string {
	t.Helper()
	return strings.TrimSpace(dlKubectl(t, "-n", dlInstallNS, "get", "cronjob", "boxe-ca-rotate", "-o", "jsonpath={.spec.schedule}"))
}

// goForgetRelease deletes the Helm release boxe's storage, keeping its
// objects, so that the tool installs boxe as a release of its own.
func goForgetRelease(t *testing.T) {
	t.Helper()
	dlKubectl(t, "-n", dlInstallNS, "delete", "secret", "-l", "owner=helm,name=boxe", "--ignore-not-found")
}

// goHandBack installs boxe as Helm release boxe again, as make deploy does,
// and removes the labels and annotations a tool left on its objects and the
// test's mark on the CRDs.
func goHandBack(t *testing.T, labels, annotations []string) {
	t.Helper()
	timing := "test"
	if liveTiming().Production {
		timing = "production"
	}
	cmd := exec.Command(filepath.Join(dlRoot, "hack", "helm-deploy.sh"))
	cmd.Dir = dlRoot
	cmd.Env = append(os.Environ(), "CTX="+dlCtx, "BOXE_TIMING="+timing)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("handing boxe back to Helm (hack/helm-deploy.sh): %v\n%s", err, out)
		return
	}
	if s := helmRelease(t, "boxe"); s.Status != "deployed" || s.Version != chartVersion(t, "boxe") {
		t.Errorf("after the hand-back, release boxe: %s, chart version %s; want deployed, %s", s.Status, s.Version, chartVersion(t, "boxe"))
	}
	if got := goRotateSchedule(t); got == goSchedule {
		t.Errorf("after the hand-back, boxe-ca-rotate keeps the upgrade's schedule %q", got)
	}

	// Each object's kind, namespace and names, from the release manifest.
	groups := map[[2]string][]string{}
	for _, k := range objectKeys(t, helmRun(t, "get", "manifest", "boxe", "-n", dlInstallNS)) {
		kind, ref, _ := strings.Cut(k, " ")
		ns, name, _ := strings.Cut(ref, "/")
		groups[[2]string{kind, ns}] = append(groups[[2]string{kind, ns}], name)
	}
	groups[[2]string{"crd", ""}] = goCRDNames(t)
	keys := make([][2]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i][0]+keys[i][1] < keys[j][0]+keys[j][1] })
	for _, g := range keys {
		ns := []string{}
		if g[1] != "" {
			ns = []string{"-n", g[1]}
		}
		strip := func(verb string, keys []string) {
			if len(keys) == 0 {
				return
			}
			args := append(append(append([]string{verb}, ns...), g[0]), groups[g]...)
			for _, k := range keys {
				args = append(args, k+"-")
			}
			if out, err := dlTry(args...); err != nil {
				t.Logf("kubectl %s: %v\n%s", strings.Join(args, " "), err, out)
			}
		}
		strip("label", labels)
		ann := annotations
		if g[0] == "crd" {
			ann = append(slices.Clone(annotations), goCRDMark)
		}
		strip("annotate", ann)
	}
}

type goCondition struct {
	Type    string `json:"type"`
	Status  string `json:"status"`
	Reason  string `json:"reason"`
	Message string `json:"message"`
}

func goCond(cs []goCondition, typ string) *goCondition {
	for i := range cs {
		if cs[i].Type == typ {
			return &cs[i]
		}
	}
	return nil
}

// goHelmRelease is the Flux source and HelmRelease for one chart version
// and values: the settings docs/install.md requires (crds: CreateReplace
// on install and upgrade), drift detection in warn mode, and the release
// as hack/helm-deploy.sh names it (boxe, in boxe-system).
func goHelmRelease(version string, values map[string]any) string {
	v, _ := json.Marshal(values)
	return fmt.Sprintf(`apiVersion: source.toolkit.fluxcd.io/v1
kind: HelmRepository
metadata: {name: boxe, namespace: %[1]s}
spec: {interval: 1m, url: %[2]q}
---
apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata: {name: boxe, namespace: %[1]s}
spec:
  interval: 10m
  timeout: 10m
  releaseName: boxe
  targetNamespace: boxe-system
  storageNamespace: boxe-system
  chart:
    spec:
      chart: boxe
      version: %[3]q
      sourceRef: {kind: HelmRepository, name: boxe}
      interval: 1m
  install: {crds: CreateReplace}
  upgrade: {crds: CreateReplace}
  driftDetection: {mode: warn}
  values: %[4]s
`, goNS, goRepoURL, version, v)
}

type goFluxRelease struct {
	Metadata struct {
		Generation int64 `json:"generation"`
	} `json:"metadata"`
	Status struct {
		ObservedGeneration     int64         `json:"observedGeneration"`
		LastHandledReconcileAt string        `json:"lastHandledReconcileAt"`
		Conditions             []goCondition `json:"conditions"`
		History                []struct {
			ChartVersion string `json:"chartVersion"`
			Status       string `json:"status"`
		} `json:"history"`
	} `json:"status"`
}

func goGetHR(t *testing.T) goFluxRelease {
	t.Helper()
	var hr goFluxRelease
	if err := json.Unmarshal([]byte(dlKubectl(t, "-n", goNS, "get", goHR, "boxe", "-o", "json")), &hr); err != nil {
		t.Fatal(err)
	}
	return hr
}

// goVersion is a chart version without build metadata, which Flux may
// append to the version it records.
func goVersion(v string) string {
	v, _, _ = strings.Cut(v, "+")
	return v
}

// goFluxReleased waits until Flux has made the HelmRelease's current spec
// a release of the chart version, by the given action (InstallSucceeded or
// UpgradeSucceeded).
func goFluxReleased(t *testing.T, version, action string) {
	t.Helper()
	dlEventually(t, 15*time.Minute, "Flux releases boxe "+version, func() (bool, string) {
		hr := goGetHR(t)
		if c := goCond(hr.Status.Conditions, "Stalled"); c != nil && c.Status == "True" {
			t.Fatalf("the HelmRelease stalled: %s: %s", c.Reason, c.Message)
		}
		ready := goCond(hr.Status.Conditions, "Ready")
		if ready == nil || hr.Status.ObservedGeneration != hr.Metadata.Generation || len(hr.Status.History) == 0 {
			return false, fmt.Sprintf("generation %d observed %d, ready %+v", hr.Metadata.Generation, hr.Status.ObservedGeneration, ready)
		}
		return ready.Status == "True" && goVersion(hr.Status.History[0].ChartVersion) == version,
			fmt.Sprintf("ready %s %s: %s; latest release %s %s", ready.Status, ready.Reason, ready.Message,
				hr.Status.History[0].ChartVersion, hr.Status.History[0].Status)
	})
	hr := goGetHR(t)
	if c := goCond(hr.Status.Conditions, "Released"); c == nil || c.Status != "True" || c.Reason != action {
		t.Errorf("Released condition %+v, want True %s", c, action)
	}
	if s := helmRelease(t, "boxe"); s.Status != "deployed" || goVersion(s.Version) != version {
		t.Errorf("Helm release boxe: %s, chart version %s; want deployed, %s", s.Status, s.Version, version)
	}
}

// goFluxNoDrift has Flux reconcile the HelmRelease once more, and checks
// that its drift detection finds the cluster as the release left it.
func goFluxNoDrift(t *testing.T) {
	t.Helper()
	at := time.Now().UTC().Format(time.RFC3339Nano)
	dlKubectl(t, "-n", goNS, "annotate", "--overwrite", goHR, "boxe", "reconcile.fluxcd.io/requestedAt="+at)
	dlEventually(t, 5*time.Minute, "Flux reconciles the HelmRelease again", func() (bool, string) {
		got := goGetHR(t).Status.LastHandledReconcileAt
		return got == at, got
	})
	hr := goGetHR(t)
	if c := goCond(hr.Status.Conditions, "Drifted"); c == nil || c.Status != "False" {
		t.Errorf("Flux's drift detection: %+v, want Drifted False (NoDriftDetected)", c)
	}
	if c := goCond(hr.Status.Conditions, "Ready"); c == nil || c.Status != "True" {
		t.Errorf("HelmRelease not ready after the reconcile: %+v", c)
	}
}

// goApplication is the Argo CD project and Application for one chart
// version and values: the settings docs/install.md requires (server-side
// apply and diff) and the release name boxe in boxe-system. No automated
// sync, so drift would show as OutOfSync rather than be synced away, and no
// resources finalizer, so deleting the Application leaves boxe installed.
func goApplication(version string, values map[string]any) string {
	v, _ := json.Marshal(values)
	return fmt.Sprintf(`apiVersion: argoproj.io/v1alpha1
kind: AppProject
metadata: {name: boxe-e2e, namespace: %[1]s}
spec:
  sourceRepos: [%[3]q]
  destinations: [{server: "https://kubernetes.default.svc", namespace: "*"}]
  clusterResourceWhitelist: [{group: "*", kind: "*"}]
---
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: %[2]s
  namespace: %[1]s
  annotations: {argocd.argoproj.io/compare-options: ServerSideDiff=true}
spec:
  project: boxe-e2e
  source:
    repoURL: %[3]q
    chart: boxe
    targetRevision: %[4]q
    helm:
      releaseName: boxe
      valuesObject: %[5]s
  destination: {server: "https://kubernetes.default.svc", namespace: boxe-system}
  syncPolicy:
    syncOptions: [ServerSideApply=true]
`, goArgoNS, goApp, goRepoURL, version, v)
}

type goArgoApp struct {
	Metadata struct {
		Annotations map[string]string `json:"annotations"`
	} `json:"metadata"`
	Operation json.RawMessage `json:"operation"`
	Status    struct {
		Sync struct {
			Status   string `json:"status"`
			Revision string `json:"revision"`
		} `json:"sync"`
		Health struct {
			Status  string `json:"status"`
			Message string `json:"message"`
		} `json:"health"`
		Resources []struct {
			Group     string `json:"group"`
			Kind      string `json:"kind"`
			Namespace string `json:"namespace"`
			Name      string `json:"name"`
			Status    string `json:"status"`
			Health    *struct {
				Status  string `json:"status"`
				Message string `json:"message"`
			} `json:"health"`
		} `json:"resources"`
		Conditions     []goCondition   `json:"conditions"`
		OperationState json.RawMessage `json:"operationState"`
	} `json:"status"`
}

type goArgoOperation struct {
	Phase     string `json:"phase"`
	Message   string `json:"message"`
	Operation struct {
		InitiatedBy struct {
			Username string `json:"username"`
		} `json:"initiatedBy"`
	} `json:"operation"`
}

func goGetApp(t *testing.T) goArgoApp {
	t.Helper()
	var a goArgoApp
	if err := json.Unmarshal([]byte(dlKubectl(t, "-n", goArgoNS, "get", goAppRes, goApp, "-o", "json")), &a); err != nil {
		t.Fatal(err)
	}
	return a
}

func (a goArgoApp) operation() goArgoOperation {
	var op goArgoOperation
	if len(a.Status.OperationState) > 0 {
		_ = json.Unmarshal(a.Status.OperationState, &op)
	}
	return op
}

// outOfSync names the resources Argo CD finds differ from the chart, and
// those that are not healthy.
func (a goArgoApp) outOfSync() (diff, unhealthy []string) {
	for _, r := range a.Status.Resources {
		id := fmt.Sprintf("%s/%s %s/%s", r.Group, r.Kind, r.Namespace, r.Name)
		if r.Status != "Synced" {
			diff = append(diff, id+" "+r.Status)
		}
		if r.Health != nil && r.Health.Status != "Healthy" {
			unhealthy = append(unhealthy, id+" "+r.Health.Status+": "+r.Health.Message)
		}
	}
	return diff, unhealthy
}

// goArgoSync has Argo CD sync the Application once, as `argocd app sync`
// does, and returns it when the sync has finished.
func goArgoSync(t *testing.T, who string) goArgoApp {
	t.Helper()
	dlEventually(t, 5*time.Minute, "no Argo CD operation is running", func() (bool, string) {
		a := goGetApp(t)
		return len(a.Operation) == 0 || string(a.Operation) == "null", string(a.Operation)
	})
	op := fmt.Sprintf(`{"operation":{"initiatedBy":{"username":%q},"sync":{"syncOptions":["ServerSideApply=true"]}}}`, who)
	dlKubectl(t, "-n", goArgoNS, "patch", goAppRes, goApp, "--type=merge", "-p", op)
	var a goArgoApp
	dlEventually(t, 15*time.Minute, "Argo CD finishes the sync by "+who, func() (bool, string) {
		a = goGetApp(t)
		o := a.operation()
		if o.Operation.InitiatedBy.Username != who {
			return false, "not started"
		}
		return o.Phase == "Succeeded" || o.Phase == "Failed" || o.Phase == "Error", o.Phase + ": " + o.Message
	})
	return a
}

// goArgoInSync waits until the Application is Synced to the chart version
// and Healthy. With watch, it then checks it still is after two hard
// refreshes a minute apart (CronJob runs, the controllers' resyncs).
func goArgoInSync(t *testing.T, version string, watch bool) {
	t.Helper()
	dlEventually(t, 10*time.Minute, "the Application is Synced and Healthy at "+version, func() (bool, string) {
		a := goGetApp(t)
		diff, unhealthy := a.outOfSync()
		return a.Status.Sync.Status == "Synced" && a.Status.Sync.Revision == version && a.Status.Health.Status == "Healthy",
			fmt.Sprintf("%s at %s, %s; differ: %v; unhealthy: %v", a.Status.Sync.Status, a.Status.Sync.Revision, a.Status.Health.Status, diff, unhealthy)
	})
	if !watch {
		return
	}
	for range 2 {
		time.Sleep(time.Minute)
		dlKubectl(t, "-n", goArgoNS, "annotate", "--overwrite", goAppRes, goApp, "argocd.argoproj.io/refresh=hard")
		var a goArgoApp
		dlEventually(t, 5*time.Minute, "Argo CD refreshes the Application", func() (bool, string) {
			a = goGetApp(t)
			_, pending := a.Metadata.Annotations["argocd.argoproj.io/refresh"]
			return !pending, "refresh pending"
		})
		if diff, unhealthy := a.outOfSync(); a.Status.Sync.Status != "Synced" || a.Status.Health.Status != "Healthy" {
			t.Fatalf("after a hard refresh the Application is %s and %s: Argo CD finds drift it cannot sync away\ndiffer: %v\nunhealthy: %v\nconditions: %+v",
				a.Status.Sync.Status, a.Status.Health.Status, diff, unhealthy, a.Status.Conditions)
		}
	}
}

// Disruptive, runs alone: hands the cluster's boxe install to Flux, then
// to Argo CD, upgrading it through each, and back to Helm.
func TestGitOps(t *testing.T) {
	if _, err := exec.LookPath("helm"); err != nil {
		t.Fatal("helm 4 is needed: the install is a Helm release")
	}
	if s := helmRelease(t, "boxe"); s.Status != "deployed" {
		t.Fatalf("release boxe is %s, want deployed (make deploy)", s.Status)
	}
	// Read the installed timings while boxe is still Helm's (goValues and
	// the hand-back use them).
	_ = liveTiming()
	if got := goRotateSchedule(t); got == goSchedule {
		t.Fatalf("boxe-ca-rotate already runs on %q, the upgrade's schedule", got)
	}

	t.Cleanup(func() {
		if os.Getenv("BOXE_E2E_KEEP") == "" {
			_, _ = dlTry("delete", "namespace", goNS, "--ignore-not-found", "--wait=false")
		}
	})
	t.Cleanup(func() {
		for _, s := range []string{"flux-up.sh", "argocd-up.sh"} {
			if out, err := goScript(s, "--down"); err != nil {
				t.Errorf("hack/%s --down: %v\n%s", s, err, out)
			}
		}
	})
	for _, s := range []string{"flux-up.sh", "argocd-up.sh"} {
		if out, err := goScript(s); err != nil {
			t.Fatalf("hack/%s: %v\n%s", s, err, out)
		}
	}

	// The Helm repository, served in the cluster.
	cpBuildImage(t, "test/e2e/chartrepo", "e2e-chartrepo")
	charts := goCharts(t)
	goApply(t, fmt.Sprintf("apiVersion: v1\nkind: Namespace\nmetadata: {name: %s}\n", goNS))
	_, _ = dlTry("-n", goNS, "delete", "configmap", "e2e-charts", "--ignore-not-found")
	// Created, not applied: the charts are too large for the last-applied
	// annotation.
	dlKubectl(t, "-n", goNS, "create", "configmap", "e2e-charts", "--from-file="+charts)
	goApply(t, fmt.Sprintf(`apiVersion: apps/v1
kind: Deployment
metadata: {name: e2e-chartrepo, namespace: %[1]s}
spec:
  replicas: 1
  selector: {matchLabels: {app: e2e-chartrepo}}
  template:
    metadata: {labels: {app: e2e-chartrepo}}
    spec:
      # Ordinary pods on sandbox nodes have no network.
      nodeSelector: {kubernetes.io/hostname: boxe-control-plane}
      securityContext: {runAsNonRoot: true, seccompProfile: {type: RuntimeDefault}}
      terminationGracePeriodSeconds: 1
      containers:
      - name: repo
        image: localhost:5001/boxe/e2e-chartrepo:dev
        imagePullPolicy: IfNotPresent
        args: [--dir=/charts, --listen=:8080]
        ports: [{name: http, containerPort: 8080}]
        readinessProbe: {httpGet: {path: /index.yaml, port: http}, periodSeconds: 2}
        resources: {limits: {memory: 32Mi}}
        securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
        volumeMounts: [{name: charts, mountPath: /charts, readOnly: true}]
      volumes: [{name: charts, configMap: {name: e2e-charts}}]
---
apiVersion: v1
kind: Service
metadata: {name: e2e-chartrepo, namespace: %[1]s}
spec:
  selector: {app: e2e-chartrepo}
  ports: [{name: http, port: 8080, targetPort: http}]
`, goNS))
	dlKubectl(t, "-n", goNS, "rollout", "restart", "deploy/e2e-chartrepo")
	dlKubectl(t, "-n", goNS, "rollout", "status", "deploy/e2e-chartrepo", "--timeout=180s")

	installCM := func() string {
		return dlKubectl(t, "-n", dlInstallNS, "get", "configmap", "boxe-install", "-o", "jsonpath={.metadata.uid} {.data}")
	}

	t.Run("flux", func(t *testing.T) {
		t.Cleanup(func() {
			// Suspended, a deleted HelmRelease leaves its release installed.
			_, _ = dlTry("-n", goNS, "patch", goHR, "boxe", "--type=merge", "-p", `{"spec":{"suspend":true}}`)
			if out, err := dlTry("-n", goNS, "delete", goHR, "boxe", "--ignore-not-found", "--wait=true", "--timeout=180s"); err != nil {
				t.Errorf("deleting the HelmRelease: %v\n%s", err, out)
			}
			goHandBack(t, goFluxLabels, nil)
		})
		before := installCM()
		goForgetRelease(t)

		// Install: the chart's CRDs replace the cluster's (Create alone
		// would leave them as they are).
		goApply(t, goHelmRelease(goV1, goValues(t)))
		goFluxReleased(t, goV1, "InstallSucceeded")
		goCRDsAt(t, "1")
		if got := installCM(); got != before {
			t.Errorf("boxe-install changed:\n%s\n%s", before, got)
		}
		goFluxNoDrift(t)

		// Upgrade: a new chart version, whose CRDs differ, and a value.
		rev := helmRelease(t, "boxe").Revision
		goApply(t, goHelmRelease(goV2, goValues(t, goUpgradeValue)))
		goFluxReleased(t, goV2, "UpgradeSucceeded")
		if got := helmRelease(t, "boxe").Revision; got != rev+1 {
			t.Errorf("release revision %d after the upgrade, want %d", got, rev+1)
		}
		goCRDsAt(t, "2")
		if got := goRotateSchedule(t); got != goSchedule {
			t.Errorf("boxe-ca-rotate schedule %q after the upgrade, want %q", got, goSchedule)
		}
		goFluxNoDrift(t)
	})

	t.Run("argocd", func(t *testing.T) {
		t.Cleanup(func() {
			// No resources finalizer: deleting the Application leaves boxe.
			if out, err := dlTry("-n", goArgoNS, "delete", goAppRes, goApp, "--ignore-not-found", "--wait=true", "--timeout=120s"); err != nil {
				t.Errorf("deleting the Application: %v\n%s", err, out)
			}
			goHandBack(t, nil, goArgoAnnots)
		})
		before := installCM()
		goForgetRelease(t)

		// Install.
		goApply(t, goApplication(goV1, goValues(t)))
		if a := goArgoSync(t, "e2e-install"); a.operation().Phase != "Succeeded" {
			t.Fatalf("sync of %s: %s: %s", goV1, a.operation().Phase, a.operation().Message)
		}
		goArgoInSync(t, goV1, true)
		goCRDsAt(t, "1")
		if got := installCM(); got != before {
			t.Errorf("boxe-install changed:\n%s\n%s", before, got)
		}

		// Upgrade: a new chart version, whose CRDs differ, and a value.
		goApply(t, goApplication(goV2, goValues(t, goUpgradeValue)))
		if a := goArgoSync(t, "e2e-upgrade"); a.operation().Phase != "Succeeded" {
			t.Fatalf("sync of %s: %s: %s", goV2, a.operation().Phase, a.operation().Message)
		}
		goArgoInSync(t, goV2, true)
		goCRDsAt(t, "2")
		if got := goRotateSchedule(t); got != goSchedule {
			t.Errorf("boxe-ca-rotate schedule %q after the upgrade, want %q", got, goSchedule)
		}

		// A changed install setting: the sync fails at boxe-install, in the
		// wave before every other object, so the gateways' Envoy
		// configurations, which name the trust domain too, stay as they are.
		objects := func() string {
			return dlKubectl(t, "-n", dlInstallNS, "get", "configmap", "boxe-install", "boxe-egress-envoy", "boxe-ingress-envoy",
				"-o", `jsonpath={range .items[*]}{.metadata.name} {.metadata.uid} {.metadata.resourceVersion}{"\n"}{end}`)
		}
		was := objects()
		changed := goValues(t, goUpgradeValue, map[string]any{"settings": map[string]any{"trustDomain": "other.example"}})
		goApply(t, goApplication(goV2, changed))
		a := goArgoSync(t, "e2e-settings")
		if a.operation().Phase == "Succeeded" {
			t.Errorf("a sync changing the trust domain succeeded")
		} else if !strings.Contains(string(a.Status.OperationState), "immutable") {
			t.Errorf("the failed sync does not say boxe-install is immutable: %s", a.Status.OperationState)
		}
		if got := objects(); got != was {
			t.Errorf("the refused sync changed objects:\n%s\n%s", was, got)
		}
		goApply(t, goApplication(goV2, goValues(t, goUpgradeValue)))
		if a := goArgoSync(t, "e2e-settings-back"); a.operation().Phase != "Succeeded" {
			t.Fatalf("sync back to the install's settings: %s: %s", a.operation().Phase, a.operation().Message)
		}
		goArgoInSync(t, goV2, false)
	})
}
