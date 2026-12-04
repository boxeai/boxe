//go:build e2e

// The k8s provider's namespace policy: the ConfigMap
// boxe-system/boxe-credprovider-k8s-namespace-policy (key
// namespace-policy.yaml), which says which Sandbox namespaces may read
// Secrets in which namespaces. Nothing is granted by default, not even a
// Sandbox's own namespace, so every suite whose Sandboxes use a
// k8s.boxe.dev credential grants its namespace through e2eGrant, which
// removes the grant when the test ends. The provider reads the policy once
// at start, so every change restarts it and waits until every new pod has
// loaded the change.
//
// The grants no suite changes while it runs (e2eSeeded: a Sandbox
// namespace reading its own Secrets) are written once, before any suite
// runs (e2eSeedGrants, from TestMain), so asking for one again neither
// writes nor restarts, and its cleanup keeps it. A restart of the provider
// is what made those suites disruptive.
package e2e

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"sigs.k8s.io/yaml"
)

const (
	e2ePolicyConfigMap = "boxe-credprovider-k8s-namespace-policy"
	e2ePolicyKey       = "namespace-policy.yaml"
)

// e2ePolicyMu serialises the read-modify-write of the policy among the
// tests of one go test process.
var e2ePolicyMu sync.Mutex

// e2ePolicyEntry is one entry of the policy, as the provider parses it.
type e2ePolicyEntry struct {
	Namespace         string             `json:"namespace"`
	AllowedNamespaces []string           `json:"allowedNamespaces"`
	SecretSelector    *e2eSecretSelector `json:"secretSelector,omitempty"`
}

type e2eSecretSelector struct {
	MatchLabels map[string]string `json:"matchLabels,omitempty"`
}

type e2ePolicyFile struct {
	Policies []e2ePolicyEntry `json:"policies"`
}

// e2eSeeded are the namespaces granted their own Secrets for the whole run.
var e2eSeeded = []string{awpNS, hcNS, g2NS, fmNS, svNS, tmNS}

// e2eSeedGrants writes e2eSeeded's grants into the policy, keeping every
// other entry, and restarts the provider if that changed anything.
func e2eSeedGrants() error {
	e2ePolicyMu.Lock()
	defer e2ePolicyMu.Unlock()
	file, err := e2eReadPolicy()
	if err != nil {
		return err
	}
	changed := false
	for _, ns := range e2eSeeded {
		want := e2ePolicyEntry{Namespace: ns, AllowedNamespaces: []string{ns}}
		var have []e2ePolicyEntry
		for _, e := range file.Policies {
			if e.Namespace == ns {
				have = append(have, e)
			}
		}
		if len(have) == 1 && e2eSameEntry(have[0], want) {
			continue
		}
		file.Policies = slices.DeleteFunc(file.Policies, func(e e2ePolicyEntry) bool { return e.Namespace == ns })
		file.Policies = append(file.Policies, want)
		changed = true
	}
	if !changed {
		return nil
	}
	if err := e2eWritePolicy(file); err != nil {
		return err
	}
	for _, args := range [][]string{
		{"-n", dlInstallNS, "rollout", "restart", "deployment/boxe-credprovider-k8s"},
		{"-n", dlInstallNS, "rollout", "status", "deployment/boxe-credprovider-k8s", "--timeout=180s"},
	} {
		if out, err := dlTry(args...); err != nil {
			return fmt.Errorf("seeding the namespace policy: %v: %s", err, out)
		}
	}
	return nil
}

func e2eSameEntry(a, b e2ePolicyEntry) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// e2eIsSeed reports whether entries are exactly sandboxNS's seeded grant.
func e2eIsSeed(sandboxNS string, entries []e2ePolicyEntry) bool {
	return slices.Contains(e2eSeeded, sandboxNS) && len(entries) == 1 &&
		e2eSameEntry(entries[0], e2ePolicyEntry{Namespace: sandboxNS, AllowedNamespaces: []string{sandboxNS}})
}

// e2eGrant lets Sandboxes of sandboxNS read Secrets in secretNSs, replacing
// any entries the helpers made for sandboxNS, restarts the provider and
// waits until it has loaded the grant. The grant is removed when t ends.
func e2eGrant(t *testing.T, sandboxNS string, secretNSs ...string) {
	t.Helper()
	entry := e2ePolicyEntry{Namespace: sandboxNS, AllowedNamespaces: secretNSs}
	e2eSetGrants(t, sandboxNS, entry)
	if e2eIsSeed(sandboxNS, []e2ePolicyEntry{entry}) {
		return // seeded: kept for the run
	}
	t.Cleanup(func() { e2eRevokeTry(sandboxNS) })
}

// e2eRegrant is e2eGrant without a cleanup of its own: for a subtest that
// restores a grant its parent made (and whose cleanup removes it), so the
// grant outlives the subtest.
func e2eRegrant(t *testing.T, sandboxNS string, secretNSs ...string) {
	t.Helper()
	e2eSetGrants(t, sandboxNS, e2ePolicyEntry{Namespace: sandboxNS, AllowedNamespaces: secretNSs})
}

// e2eGrantSelected is e2eRegrant narrowed by a secretSelector: only Secrets
// carrying every label in labels are served.
func e2eGrantSelected(t *testing.T, sandboxNS string, labels map[string]string, secretNSs ...string) {
	t.Helper()
	e2eSetGrants(t, sandboxNS, e2ePolicyEntry{Namespace: sandboxNS, AllowedNamespaces: secretNSs,
		SecretSelector: &e2eSecretSelector{MatchLabels: labels}})
}

// e2eRevoke removes sandboxNS's entries now (no wait for the cleanup),
// restarts the provider and waits until it has loaded the change.
func e2eRevoke(t *testing.T, sandboxNS string) {
	t.Helper()
	e2eSetGrants(t, sandboxNS)
}

// e2eRevokeTry removes sandboxNS's entries and restarts the provider,
// without waiting: for cleanups. The next grant's restart waits.
func e2eRevokeTry(sandboxNS string) {
	e2ePolicyMu.Lock()
	defer e2ePolicyMu.Unlock()
	file, err := e2eReadPolicy()
	if err != nil {
		return
	}
	if !slices.ContainsFunc(file.Policies, func(e e2ePolicyEntry) bool { return e.Namespace == sandboxNS }) {
		return
	}
	file.Policies = slices.DeleteFunc(file.Policies, func(e e2ePolicyEntry) bool { return e.Namespace == sandboxNS })
	if e2eWritePolicy(file) != nil {
		return
	}
	_, _ = dlTry("-n", dlInstallNS, "rollout", "restart", "deployment/boxe-credprovider-k8s")
}

// e2eSetGrants replaces sandboxNS's entries with entries (none revokes),
// leaving every other namespace's entries as they are, then restarts the
// provider and waits until every pod has loaded the change.
func e2eSetGrants(t *testing.T, sandboxNS string, entries ...e2ePolicyEntry) {
	t.Helper()
	e2ePolicyMu.Lock()
	defer e2ePolicyMu.Unlock()
	file, err := e2eReadPolicy()
	if err != nil {
		t.Fatal(err)
	}
	var have []e2ePolicyEntry
	for _, e := range file.Policies {
		if e.Namespace == sandboxNS {
			have = append(have, e)
		}
	}
	same := len(have) == len(entries)
	for i := range have {
		same = same && e2eSameEntry(have[i], entries[i])
	}
	if !same {
		file.Policies = slices.DeleteFunc(file.Policies, func(e e2ePolicyEntry) bool { return e.Namespace == sandboxNS })
		file.Policies = append(file.Policies, entries...)
		if err := e2eWritePolicy(file); err != nil {
			t.Fatal(err)
		}
		dlKubectl(t, "-n", dlInstallNS, "rollout", "restart", "deployment/boxe-credprovider-k8s")
		dlKubectl(t, "-n", dlInstallNS, "rollout", "status", "deployment/boxe-credprovider-k8s", "--timeout=180s")
	}
	var want []string
	for _, e := range entries {
		want = append(want, e.AllowedNamespaces...)
	}
	slices.Sort(want)
	want = slices.Compact(want)
	e2eGrantLoaded(t, sandboxNS, len(entries) > 0, want)
}

// e2eReadPolicy is the policy as the ConfigMap holds it; none is empty.
func e2eReadPolicy() (e2ePolicyFile, error) {
	var file e2ePolicyFile
	out, err := dlTry("-n", dlInstallNS, "get", "configmap", e2ePolicyConfigMap, "--ignore-not-found", "-o", "json")
	if err != nil {
		return file, fmt.Errorf("reading the namespace policy: %v", err)
	}
	if strings.TrimSpace(out) == "" {
		return file, nil
	}
	var cm struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &cm); err != nil {
		return file, fmt.Errorf("decoding the namespace policy ConfigMap: %v", err)
	}
	if err := yaml.UnmarshalStrict([]byte(cm.Data[e2ePolicyKey]), &file); err != nil {
		return file, fmt.Errorf("parsing the namespace policy: %v", err)
	}
	return file, nil
}

// e2eWritePolicy writes the whole policy back.
func e2eWritePolicy(file e2ePolicyFile) error {
	if file.Policies == nil {
		file.Policies = []e2ePolicyEntry{}
	}
	data, err := yaml.Marshal(file)
	if err != nil {
		return err
	}
	cm, _ := json.Marshal(map[string]any{"apiVersion": "v1", "kind": "ConfigMap",
		"metadata": map[string]any{"name": e2ePolicyConfigMap, "namespace": dlInstallNS},
		"data":     map[string]string{e2ePolicyKey: string(data)}})
	cmd := exec.Command("kubectl", "--context", dlCtx, "apply", "-f", "-")
	cmd.Dir, cmd.Stdin = dlRoot, strings.NewReader(string(cm))
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("writing the namespace policy: %v\n%s", err, out)
	}
	return nil
}

// e2eGrantLoaded waits until every running boxe-credprovider-k8s pod's
// last "namespace policy loaded" line grants sandboxNS exactly want, or,
// for present false, does not name it.
func e2eGrantLoaded(t *testing.T, sandboxNS string, present bool, want []string) {
	t.Helper()
	what := fmt.Sprintf("namespace policy granting %s %v", sandboxNS, want)
	if !present {
		what = "namespace policy without " + sandboxNS
	}
	dlEventually(t, 2*time.Minute, what+" loaded by every k8s provider pod", func() (bool, string) {
		pods := dlPods(t, "app.kubernetes.io/name=boxe-credprovider-k8s")
		if len(pods) == 0 {
			return false, "no running provider pod"
		}
		for _, p := range pods {
			out, err := dlTry("-n", dlInstallNS, "logs", p, "-c", "server")
			if err != nil {
				return false, err.Error()
			}
			var last map[string]any
			for _, l := range strings.Split(out, "\n") {
				var m map[string]any
				if json.Unmarshal([]byte(l), &m) == nil && m["msg"] == "namespace policy loaded" {
					last = m
				}
			}
			if last == nil {
				return false, p + " has not loaded the namespace policy"
			}
			grants, _ := last["grants"].(map[string]any)
			raw, has := grants[sandboxNS]
			if !present {
				if has {
					return false, fmt.Sprintf("%s still grants %s %v", p, sandboxNS, raw)
				}
				continue
			}
			var got []string
			if l, ok := raw.([]any); ok {
				for _, v := range l {
					s, _ := v.(string)
					got = append(got, s)
				}
			}
			if !has || !slices.Equal(got, want) {
				return false, fmt.Sprintf("%s grants %s %v, want %v", p, sandboxNS, got, want)
			}
		}
		return true, ""
	})
}

// e2eIngressDomain is the ingress domain of the test install.
const e2eIngressDomain = "sandboxes.internal"

// e2eSeedDNS makes cluster DNS answer every name under e2eIngressDomain
// with the boxe-ingress Service address, for the whole run: the Guests reach
// other Sandboxes' ports there (through the DNS relay), as an install's
// DNS must (the ingress gateway contract). It replaces a zone an earlier
// run left for another address, and restarts CoreDNS only if it changed the
// Corefile.
func e2eSeedDNS() error {
	ip, err := dlTry("-n", dlInstallNS, "get", "service", "boxe-ingress", "-o", "jsonpath={.spec.clusterIP}")
	if err != nil {
		return fmt.Errorf("the boxe-ingress Service: %v: %s", err, ip)
	}
	corefile, err := dlTry("-n", "kube-system", "get", "configmap", "coredns", "-o", "jsonpath={.data.Corefile}")
	if err != nil {
		return fmt.Errorf("reading CoreDNS's Corefile: %v: %s", err, corefile)
	}
	zone := fmt.Sprintf(`%s:53 {
    errors
    template IN A {
        answer "{{ .Name }} 30 IN A %s"
    }
    template IN AAAA {
        rcode NOERROR
    }
}
`, e2eIngressDomain, strings.TrimSpace(ip))
	if strings.Contains(corefile, zone) {
		return nil
	}
	old := regexp.MustCompile(`(?s)\n?` + regexp.QuoteMeta(e2eIngressDomain) + `:53 \{.*?\n\}\n`)
	corefile = old.ReplaceAllString(corefile, "")
	b, _ := json.Marshal(map[string]any{"data": map[string]string{"Corefile": strings.TrimRight(corefile, "\n") + "\n" + zone}})
	for _, args := range [][]string{
		{"-n", "kube-system", "patch", "configmap", "coredns", "--type=merge", "-p", string(b)},
		{"-n", "kube-system", "rollout", "restart", "deploy/coredns"},
		{"-n", "kube-system", "rollout", "status", "deploy/coredns", "--timeout=120s"},
	} {
		if out, err := dlTry(args...); err != nil {
			return fmt.Errorf("seeding the %s zone: %v: %s", e2eIngressDomain, err, out)
		}
	}
	return nil
}

// e2eProviderCalls is a snapshot of the calls a Credential Provider has
// logged for Sandboxes of one namespace: one "served credential" or
// "refused credential" line per call, each naming the caller's SPIFFE ID.
// Counting one namespace's calls, not a cluster-wide metric, keeps a "the
// provider was not called" check true while other suites fetch credentials.
type e2eProviderCalls struct {
	pods  string
	calls int
}

// e2eProviderCallsOf counts the calls the provider app (its
// app.kubernetes.io/name) has logged for Sandboxes of ns.
func e2eProviderCallsOf(t *testing.T, app, ns string) e2eProviderCalls {
	t.Helper()
	pods := dlPods(t, "app.kubernetes.io/name="+app)
	slices.Sort(pods)
	var c e2eProviderCalls
	c.pods = strings.Join(pods, " ")
	for _, p := range pods {
		out, err := dlTry("-n", dlInstallNS, "logs", p, "-c", "server", "--tail=-1")
		if err != nil {
			t.Fatalf("logs of %s: %v", p, err)
		}
		for _, l := range strings.Split(out, "\n") {
			var m map[string]any
			if json.Unmarshal([]byte(l), &m) != nil || (m["msg"] != "served credential" && m["msg"] != "refused credential") {
				continue
			}
			if id, _ := m["sandbox_spiffe_id"].(string); strings.Contains(id, "/ns/"+ns+"/") {
				c.calls++
			}
		}
	}
	return c
}

// e2eNoProviderCall fails t unless the provider logged no call for ns
// between before and now. A provider pod that restarted in between took
// its log with it, so that fails too: the check cannot tell.
func e2eNoProviderCall(t *testing.T, app, ns string, before e2eProviderCalls, what string) {
	t.Helper()
	after := e2eProviderCallsOf(t, app, ns)
	switch {
	case after.pods != before.pods:
		t.Errorf("%s: the %s pods changed during the check (%s -> %s), so its log cannot show the provider was not called", what, app, before.pods, after.pods)
	case after.calls != before.calls:
		t.Errorf("%s: %s logged %d call(s) for %s: the provider was called", what, app, after.calls-before.calls, ns)
	}
}
