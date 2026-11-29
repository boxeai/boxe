//go:build e2e

// The k8s provider's grant table (D91, P5.9): which Sandbox namespaces may
// read Secrets in which namespaces. It grants nothing by default, not even a
// Sandbox's own namespace, so every suite whose Sandboxes use a
// k8s.boxe.dev credential grants its namespace through e2eGrant, which
// removes the grant when the test ends.
package e2e

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// e2eGrantsCM is the grant table, boxe-system/boxe-credprovider-k8s-grants.
const e2eGrantsCM = "boxe-credprovider-k8s-grants"

// e2eGrant lets Sandboxes of sandboxNS read Secrets in secretNSs (each
// still needs the label boxe.dev/credential: "true"), replacing any grant
// sandboxNS had, and waits until every boxe-credprovider-k8s pod has
// loaded it. The grant is removed when t ends. Each Sandbox namespace is
// its own data key, so suites that run side by side never overwrite each
// other's grants (a JSON merge patch touches one key).
func e2eGrant(t *testing.T, sandboxNS string, secretNSs ...string) {
	t.Helper()
	list, _ := json.Marshal(secretNSs)
	e2eGrantPatch(t, sandboxNS, string(list))
	t.Cleanup(func() { e2eRevokeTry(sandboxNS) })
}

// e2eRegrant is e2eGrant without a cleanup of its own: for a subtest that
// restores a grant its parent made (and whose cleanup removes it), so the
// grant outlives the subtest.
func e2eRegrant(t *testing.T, sandboxNS string, secretNSs ...string) {
	t.Helper()
	list, _ := json.Marshal(secretNSs)
	e2eGrantPatch(t, sandboxNS, string(list))
}

// e2eRevoke removes sandboxNS's grant now (no wait for the cleanup) and
// waits until every provider pod has loaded the change.
func e2eRevoke(t *testing.T, sandboxNS string) {
	t.Helper()
	e2eGrantPatch(t, sandboxNS, "")
}

func e2eRevokeTry(sandboxNS string) {
	_, _ = dlTry("-n", dlInstallNS, "patch", "configmap", e2eGrantsCM, "--type", "merge",
		"-p", fmt.Sprintf(`{"data":{%q:null}}`, sandboxNS))
}

// e2eGrantPatch sets (value non-empty) or removes sandboxNS's key, then
// waits for the providers to log the ConfigMap's new resourceVersion.
func e2eGrantPatch(t *testing.T, sandboxNS, value string) {
	t.Helper()
	// Created empty if absent; an AlreadyExists is the usual case.
	_, _ = dlTry("-n", dlInstallNS, "create", "configmap", e2eGrantsCM)
	v := "null"
	if value != "" {
		b, _ := json.Marshal(value)
		v = string(b)
	}
	rv := strings.TrimSpace(dlKubectl(t, "-n", dlInstallNS, "patch", "configmap", e2eGrantsCM, "--type", "merge",
		"-p", fmt.Sprintf(`{"data":{%q:%s}}`, sandboxNS, v), "-o", "jsonpath={.metadata.resourceVersion}"))
	e2eGrantLoaded(t, rv)
}

// e2eGrantLoaded waits until every boxe-credprovider-k8s pod logged the
// grant table at resourceVersion rv or later (the watch is live: no
// restart). A resourceVersion is opaque, so "or later" is: the pod's last
// load is rv, or the ConfigMap has moved on since.
func e2eGrantLoaded(t *testing.T, rv string) {
	t.Helper()
	dlEventually(t, time.Minute, "grant table "+rv+" loaded by every k8s provider", func() (bool, string) {
		cur := strings.TrimSpace(dlKubectl(t, "-n", dlInstallNS, "get", "configmap", e2eGrantsCM, "-o", "jsonpath={.metadata.resourceVersion}"))
		for _, p := range dlPods(t, "app.kubernetes.io/name=boxe-credprovider-k8s") {
			out, err := dlTry("-n", dlInstallNS, "logs", p, "-c", "server", "--since=30m")
			if err != nil {
				return false, err.Error()
			}
			last := ""
			for _, l := range strings.Split(out, "\n") {
				var m map[string]any
				if json.Unmarshal([]byte(l), &m) == nil && m["msg"] == "grant table loaded" {
					last, _ = m["resource_version"].(string)
				}
			}
			if last != rv && last != cur {
				return false, fmt.Sprintf("%s last loaded %q, want %q", p, last, rv)
			}
		}
		return true, ""
	})
}
