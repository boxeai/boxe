//go:build e2e

// The k8s provider's grant table: the cluster's CredentialGrants, which say
// which Sandbox namespaces may read Secrets in which namespaces. Nothing is
// granted by default, not even a Sandbox's own namespace, so every suite
// whose Sandboxes use a k8s.boxe.dev credential grants its namespace
// through e2eGrant, which removes the grant when the test ends.
package e2e

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// e2eGrantName is the CredentialGrant a suite's helpers own for
// sandboxNS. Each Sandbox namespace has its own object, so suites that run
// side by side never overwrite each other's grants.
func e2eGrantName(sandboxNS string) string { return "e2e-" + sandboxNS }

// e2eGrant lets Sandboxes of sandboxNS read Secrets in secretNSs, replacing
// any grant the helpers made for sandboxNS, and waits until every
// boxe-credprovider-k8s pod has loaded it. The grant is removed when t
// ends.
func e2eGrant(t *testing.T, sandboxNS string, secretNSs ...string) {
	t.Helper()
	e2eGrantApply(t, sandboxNS, secretNSs)
	t.Cleanup(func() { e2eRevokeTry(sandboxNS) })
}

// e2eRegrant is e2eGrant without a cleanup of its own: for a subtest that
// restores a grant its parent made (and whose cleanup removes it), so the
// grant outlives the subtest.
func e2eRegrant(t *testing.T, sandboxNS string, secretNSs ...string) {
	t.Helper()
	e2eGrantApply(t, sandboxNS, secretNSs)
}

// e2eRevoke deletes sandboxNS's grant now (no wait for the cleanup) and
// waits until every provider pod has loaded the change.
func e2eRevoke(t *testing.T, sandboxNS string) {
	t.Helper()
	dlKubectl(t, "delete", "credentialgrant", e2eGrantName(sandboxNS), "--ignore-not-found", "--wait=true")
	e2eGrantLoaded(t, e2eGrantName(sandboxNS), "")
}

func e2eRevokeTry(sandboxNS string) {
	_, _ = dlTry("delete", "credentialgrant", e2eGrantName(sandboxNS), "--ignore-not-found")
}

// e2eGrantApply creates or replaces sandboxNS's CredentialGrant, then waits
// for the providers to log its new resourceVersion.
func e2eGrantApply(t *testing.T, sandboxNS string, secretNSs []string) {
	t.Helper()
	nss, _ := json.Marshal(secretNSs)
	manifest := fmt.Sprintf(`{"apiVersion":"boxe.samueltorres.github.io/v1alpha1","kind":"CredentialGrant",
"metadata":{"name":%q},"spec":{"sandboxNamespace":%q,"secretNamespaces":%s}}`, e2eGrantName(sandboxNS), sandboxNS, nss)
	cmd := exec.Command("kubectl", "--context", dlCtx, "apply", "--server-side", "--force-conflicts", "--field-manager=boxe-e2e",
		"-f", "-", "-o", "jsonpath={.metadata.resourceVersion}")
	cmd.Dir, cmd.Stdin = dlRoot, strings.NewReader(manifest)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("applying CredentialGrant %s: %v\n%s", e2eGrantName(sandboxNS), err, out)
	}
	e2eGrantLoaded(t, e2eGrantName(sandboxNS), strings.TrimSpace(string(out)))
}

// e2eGrantLoaded waits until every boxe-credprovider-k8s pod loaded the
// change to CredentialGrant name (the watch is live: no restart): the
// pod's last "grant table loaded" line lists the grant at resourceVersion
// rv or later, or, for rv "", does not list it. A later version is
// boxe-controller's status write, which the provider also loads.
func e2eGrantLoaded(t *testing.T, name, rv string) {
	t.Helper()
	what := "CredentialGrant " + name + " at " + rv
	if rv == "" {
		what = "deletion of CredentialGrant " + name
	}
	dlEventually(t, time.Minute, what+" loaded by every k8s provider", func() (bool, string) {
		for _, p := range dlPods(t, "app.kubernetes.io/name=boxe-credprovider-k8s") {
			out, err := dlTry("-n", dlInstallNS, "logs", p, "-c", "server", "--since=30m")
			if err != nil {
				return false, err.Error()
			}
			var last map[string]any
			for _, l := range strings.Split(out, "\n") {
				var m map[string]any
				if json.Unmarshal([]byte(l), &m) == nil && m["msg"] == "grant table loaded" {
					last = m
				}
			}
			if last == nil {
				return false, p + " has not loaded the grant table"
			}
			versions, _ := last["versions"].(map[string]any)
			if got, _ := versions[name].(string); !rvReached(got, rv) {
				return false, fmt.Sprintf("%s last loaded %s at %q, want %q or later", p, name, got, rv)
			}
		}
		return true, ""
	})
}

// rvReached reports whether resourceVersion got is want or later. Both are
// etcd revisions here, compared as integers; "" (absent) matches only "".
func rvReached(got, want string) bool {
	if want == "" || got == "" {
		return got == want
	}
	g, err1 := strconv.ParseUint(got, 10, 64)
	w, err2 := strconv.ParseUint(want, 10, 64)
	return err1 == nil && err2 == nil && g >= w
}
