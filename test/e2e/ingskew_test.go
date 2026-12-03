//go:build e2e

// P5.7 end-to-end: the CRD skew guard in boxe-ingress, on kind, modelled on
// TestRoutes/crd-skew (D25, D80) for the Ingress Gateway.
//
// One Direct Sandbox (isk-web, a Kata Guest running
// test/e2e/ingress/echo.py on 8080, profile e2e-ingskew) and two Service
// Callers on the control plane with component certificates
// (test/e2e/ingress/client): isk-allowed, whom IngressPolicy isk-allow
// admits to isk-web:8080, and isk-other, whom only IngressPolicy isk-never
// names, and isk-never selects profile e2e-ingskew-nobody: no Sandbox. With
// spec.sandboxSelector.matchLabels pruned, isk-never would select every
// Sandbox of the namespace and admit isk-other to isk-web. The test shows:
//
//   - baseline: isk-allowed gets 200 from the Guest, isk-other 403
//     not_allowed (event caller_not_allowed), on every boxe-ingress replica;
//   - selector-stripped: with the IngressPolicy CRD stripped of
//     sandboxSelector.matchLabels (the API server then serves isk-never
//     without it), every request of both Callers is refused, never
//     admitted: 403 not_allowed whose event is ingress_policy_untrusted (or
//     503 policy_unknown just after the CRD change, or no answer once a
//     replica is out of its Service); boxe_decisions_total counts
//     ingress_policy_untrusted, and boxe-ingress is not ready. With the CRD
//     restored, isk-allowed gets 200 again and isk-other 403
//     caller_not_allowed, and both policies' stored specs are unchanged;
//   - sentinel-deleted: likewise with the IngressPolicy schema sentinel
//     deleted, until it is applied again;
//   - an invariant prober sends isk-other's request to every replica for the
//     whole test: none ever gets a 200.
//
// Requests go to each replica's pod address (Envoy :8443) rather than the
// Service, so that a replica that is not ready still answers and its
// refusals can be seen. The real CRD and sentinel are restored in a cleanup
// registered before the first strip, even on failure: a leaked stripped CRD
// breaks every later suite.
//
// Needs boxe-ingress deployed from this tree (deploy/charts/boxe/templates/settings.yaml,
// deploy/charts/boxe/templates/ingress-schema-sentinel.yaml, deploy/charts/boxe/templates/boxe-ingress.yaml
// and the boxe-ingress-extproc image). Builds and loads the e2e client
// image. BOXE_E2E_KEEP=1 keeps the namespace.
//
//	go test -tags e2e ./test/e2e/ -run TestIngressCRDSkew -count=1 -v
package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"sigs.k8s.io/yaml"
)

const (
	iskNS      = "boxe-e2e-ingskew"
	iskHost    = "8080-isk-web.direct." + iskNS + ".sandboxes.internal"
	iskCRD     = "ingresspolicies.boxe.samueltorres.github.io"
	iskAllowed = "spiffe://boxe.local/ns/" + iskNS + "/sa/isk-allowed"
	iskOther   = "spiffe://boxe.local/ns/" + iskNS + "/sa/isk-other"
)

const iskManifests = `apiVersion: agents.x-k8s.io/v1beta1
kind: Sandbox
metadata: {name: isk-web, namespace: ` + iskNS + `}
spec:
  podTemplate:
    metadata: {labels: {boxe.dev/profile: e2e-ingskew}}
    spec:
      runtimeClassName: kata-qemu
      automountServiceAccountToken: false
      nodeSelector: {kubernetes.io/hostname: boxe-worker}
      tolerations:
      - {key: boxe.dev/sandbox-node, operator: Exists}
      - {key: boxe.dev/not-enforcing, operator: Exists}
      terminationGracePeriodSeconds: 0
      containers:
      - name: web
        image: python:3.13-alpine
        command: [python3, /echo/echo.py]
        ports: [{containerPort: 8080}]
        resources: {limits: {memory: 256Mi}}
        volumeMounts: [{name: echo, mountPath: /echo}]
      volumes:
      - {name: echo, configMap: {name: isk-echo}}
---
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: IngressPolicy
metadata: {name: isk-allow, namespace: ` + iskNS + `}
spec:
  sandboxSelector: {matchLabels: {boxe.dev/profile: e2e-ingskew}}
  rules:
  - ports: [8080]
    from: [{spiffeIDs: ["` + iskAllowed + `"]}]
---
apiVersion: boxe.samueltorres.github.io/v1alpha1
kind: IngressPolicy
metadata: {name: isk-never, namespace: ` + iskNS + `}
spec:
  sandboxSelector: {matchLabels: {boxe.dev/profile: e2e-ingskew-nobody}}
  rules:
  - ports: [8080]
    from: [{spiffeIDs: ["` + iskOther + `"]}]
`

// iskCaller is a Service Caller pod: the e2e client with its component
// certificate and the ingress serving CA.
func iskCaller(name string) string {
	return fmt.Sprintf(`---
apiVersion: v1
kind: ServiceAccount
metadata: {name: %[1]s, namespace: %[2]s}
---
apiVersion: v1
kind: Pod
metadata: {name: %[1]s, namespace: %[2]s}
spec:
  serviceAccountName: %[1]s
  nodeSelector: {kubernetes.io/hostname: boxe-control-plane}
  tolerations: [{key: node-role.kubernetes.io/control-plane, operator: Exists, effect: NoSchedule}]
  terminationGracePeriodSeconds: 1
  securityContext: {runAsNonRoot: true, runAsUser: 65532, seccompProfile: {type: RuntimeDefault}}
  containers:
  - name: client
    image: localhost:5001/boxe/e2e-ingress-client:dev
    imagePullPolicy: IfNotPresent
    args: [serve]
    resources: {limits: {memory: 64Mi}}
    securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
    volumeMounts:
    - {name: id, mountPath: /var/run/boxe-id, readOnly: true}
    - {name: ingress-ca, mountPath: /var/run/ingress-ca, readOnly: true}
  volumes:
  - name: id
    projected:
      sources:
      - podCertificate:
          signerName: boxe.dev/component-identity
          keyType: ECDSAP256
          credentialBundlePath: credentialbundle.pem
  - name: ingress-ca
    projected:
      sources:
      - clusterTrustBundle: {signerName: boxe.dev/ingress-serving, labelSelector: {}, path: ca.pem}
`, name, iskNS)
}

// iskGet is one request from a caller pod to one gateway address. Status 0
// is no answer (no HTTP response: a refused or reset connection).
func iskGet(e *env, pod, addr string) igResult {
	out, err := e.kubectl("-n", iskNS, "exec", pod, "--", "/app", "get", "-addr", addr, "-host", iskHost,
		"-path", "/isk", "-cert", "/var/run/boxe-id/credentialbundle.pem", "-timeout", "10s")
	var r igResult
	if jerr := json.Unmarshal([]byte(strings.TrimSpace(out)), &r); jerr != nil {
		r.Err = fmt.Sprintf("client output %q: %v %v", out, err, jerr)
	}
	return r
}

// iskEventReason is the reason of the gateway's one ingress event for
// requestID, "" if none is found within 30 s.
func iskEventReason(t *testing.T, e *env, requestID string) string {
	t.Helper()
	if requestID == "" {
		return ""
	}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		for _, ev := range igDecisions(t, e, "app.kubernetes.io/name=boxe-ingress", "extproc") {
			if ev["request_id"] == requestID {
				return fmt.Sprint(ev["reason"])
			}
		}
		time.Sleep(2 * time.Second)
	}
	return ""
}

// Disruptive, runs alone: downgrades the IngressPolicy CRD and its sentinel.
func TestIngressCRDSkew(t *testing.T) {
	e := &env{t: t, env: dockerEnv(t)}
	e.mustKubectl("-n", agentNS, "rollout", "status", "deploy/boxe-ingress", "--timeout=180s")
	if got := e.jsonpath("clusterrole", "boxe-ingress", "", `{.rules[?(@.resources[0]=="customresourcedefinitions")].resourceNames[0]}`); got != iskCRD {
		t.Fatalf("boxe-ingress cannot read its CRD (%q): install this tree's chart (make deploy)", got)
	}
	igBuildClient(t, e)

	_, _ = e.kubectl("delete", "ns", iskNS, "--wait=true", "--timeout=180s")
	if os.Getenv("BOXE_E2E_KEEP") == "" {
		t.Cleanup(func() { _, _ = e.kubectl("delete", "ns", iskNS, "--wait=false") })
	}
	e.mustKubectl("create", "ns", iskNS)
	e.mustKubectl("-n", iskNS, "create", "configmap", "isk-echo", "--from-file=echo.py="+filepath.Join(root, "test", "e2e", "ingress", "echo.py"))
	e.must([]byte(iskManifests+iskCaller("isk-allowed")+iskCaller("isk-other")), "kubectl", "--context", ctx, "apply", "-f", "-")
	for _, p := range []string{"isk-web", "isk-allowed", "isk-other"} {
		eventually(t, "pod "+p, 3*time.Minute, func() (bool, string) {
			_, err := e.kubectl("-n", iskNS, "get", "pod", p)
			return err == nil, ""
		})
		e.waitPodReady(iskNS, p, 5*time.Minute)
	}

	// Every replica, by pod address: a replica out of its Service still
	// answers there.
	var addrs []string
	for _, ip := range strings.Fields(e.mustKubectl("-n", agentNS, "get", "pods", "-l", "app.kubernetes.io/name=boxe-ingress",
		"--field-selector=status.phase=Running", "-o", "jsonpath={.items[*].status.podIP}")) {
		addrs = append(addrs, ip+":8443")
	}
	if len(addrs) == 0 {
		t.Fatal("no boxe-ingress pods")
	}
	t.Logf("boxe-ingress replicas at %v", addrs)

	crdFile := crdPath("boxe.samueltorres.github.io_ingresspolicies.yaml")
	sentinelFile := installManifest("ingress-schema-sentinel.yaml")
	applyCRD := func(file string) error {
		if out, err := e.kubectl("apply", "--server-side", "--force-conflicts", "--field-manager=boxe-e2e-ingskew", "-f", file); err != nil {
			return fmt.Errorf("applying %s: %v\n%s", file, err, out)
		}
		return nil
	}
	// The sentinel as served, in short: both selectors' matchLabels, and two
	// of its schema canaries (D82).
	const sentinelIntact = "never,never,D82,D82"
	sentinelServed := func() string {
		out, err := e.kubectl("-n", agentNS, "get", "ingresspolicy", "boxe-schema-sentinel", "-o",
			`jsonpath={.spec.sandboxSelector.matchLabels.boxe\.dev/schema-sentinel},{.spec.rules[0].from[4].sandboxes.matchLabels.boxe\.dev/schema-sentinel},{.spec.boxeSchemaCanary},{.spec.rules[0].from[4].sandboxes.boxeSchemaCanary}`)
		if err != nil {
			return "error: " + strings.TrimSpace(out)
		}
		return strings.TrimSpace(out)
	}
	restoreSentinel := func() error {
		deadline := time.Now().Add(2 * time.Minute)
		for {
			out, err := e.kubectl("apply", "-f", sentinelFile)
			if got := sentinelServed(); err == nil && got == sentinelIntact {
				return nil
			} else if time.Now().After(deadline) {
				return fmt.Errorf("the IngressPolicy schema sentinel is not served intact (%s): %v %s", got, err, out)
			}
			time.Sleep(2 * time.Second)
		}
	}
	if got := sentinelServed(); got != sentinelIntact {
		t.Fatalf("the IngressPolicy schema sentinel is not served intact before the test (%s): apply %s", got, sentinelFile)
	}

	// The invariant prober, registered first so that it is checked last,
	// after the restore: isk-other is never admitted.
	var (
		pmu    sync.Mutex
		counts = map[string]int{}
		total  int
		bad    []string
	)
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			r := iskGet(e, "isk-other", addrs[i%len(addrs)])
			pmu.Lock()
			total++
			counts[fmt.Sprintf("%d %s", r.Status, r.Reason)]++
			if r.Status == 200 {
				bad = append(bad, fmt.Sprintf("%+v", r))
			}
			pmu.Unlock()
		}
	}()
	t.Cleanup(func() {
		close(stop)
		<-done
		pmu.Lock()
		defer pmu.Unlock()
		for _, b := range bad {
			t.Errorf("prober: isk-other was admitted: %s", b)
		}
		t.Logf("prober: %d requests by isk-other: %v", total, counts)
		if total < 30 || counts["403 not_allowed"] == 0 {
			t.Errorf("prober: %d requests, %v: it did not run for the whole test", total, counts)
		}
	})
	// The real CRD and sentinel, restored even on failure, before anything
	// is stripped.
	t.Cleanup(func() {
		if err := applyCRD(crdFile); err != nil {
			t.Errorf("restoring the IngressPolicy CRD: %v", err)
		}
		if out, err := e.kubectl("wait", "--for=condition=Established", "crd/"+iskCRD, "--timeout=60s"); err != nil {
			t.Errorf("IngressPolicy CRD not established: %v\n%s", err, out)
		}
		if err := restoreSentinel(); err != nil {
			t.Errorf("restoring the IngressPolicy schema sentinel: %v", err)
		}
	})

	// specs are the stored specs of the test's policies, as served.
	specs := func(t *testing.T) map[string]string {
		t.Helper()
		var l struct {
			Items []struct {
				Metadata struct {
					Name string `json:"name"`
				} `json:"metadata"`
				Spec map[string]any `json:"spec"`
			} `json:"items"`
		}
		if err := json.Unmarshal([]byte(e.mustKubectl("-n", iskNS, "get", "ingresspolicy", "-o", "json")), &l); err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, it := range l.Items {
			b, _ := json.Marshal(it.Spec)
			out[it.Metadata.Name] = string(b)
		}
		return out
	}
	// normal: on every replica, isk-allowed is delivered to the Guest and
	// isk-other refused caller_not_allowed.
	normal := func(t *testing.T, what string) {
		t.Helper()
		for _, a := range addrs {
			eventually(t, what+": isk-allowed delivered by "+a, 3*time.Minute, func() (bool, string) {
				r := iskGet(e, "isk-allowed", a)
				return r.Status == 200 && strings.Contains(r.Body, `"hostname": "isk-web"`) || r.Status == 200 && strings.Contains(r.Body, `"hostname":"isk-web"`), fmt.Sprintf("%+v", r)
			})
			r := iskGet(e, "isk-other", a)
			if r.Status != 403 || r.Reason != "not_allowed" {
				t.Fatalf("%s: isk-other at %s: %+v, want 403 not_allowed", what, a, r)
			}
			if got := iskEventReason(t, e, r.Headers["x-request-id"]); got != "caller_not_allowed" {
				t.Fatalf("%s: isk-other's event reason %q, want caller_not_allowed", what, got)
			}
		}
		e.mustKubectl("-n", agentNS, "rollout", "status", "deploy/boxe-ingress", "--timeout=180s")
	}
	untrustedSeen := func() float64 {
		sum := 0.0
		for _, p := range igPods(e, agentNS, "app.kubernetes.io/name=boxe-ingress") {
			body, _ := e.kubectl("get", "--raw", fmt.Sprintf("/api/v1/namespaces/%s/pods/%s:9091/proxy/metrics", agentNS, p))
			for _, l := range strings.Split(body, "\n") {
				if !strings.HasPrefix(l, "boxe_decisions_total{") || !strings.Contains(l, `reason="ingress_policy_untrusted"`) {
					continue
				}
				var v float64
				if _, err := fmt.Sscan(l[strings.LastIndexByte(l, ' ')+1:], &v); err == nil {
					sum += v
				}
			}
		}
		return sum
	}
	// window: once the gateway has seen the change (a 403 not_allowed whose
	// event is ingress_policy_untrusted; isk-other is never admitted even
	// before), every request of both Callers on every replica is refused for
	// d; the counter grows and boxe-ingress goes unready.
	refused := func(r igResult) bool {
		return r.Status == 403 && r.Reason == "not_allowed" || r.Status == 503 && r.Reason == "policy_unknown" || r.Status == 0
	}
	window := func(t *testing.T, what string, d time.Duration) {
		t.Helper()
		before := untrustedSeen()
		// Each replica sees the change at its own time: until it has, it
		// decides from the policies as last listed intact (isk-allowed may
		// still get a 200 there; isk-other never does).
		seen := map[string]bool{}
		eventually(t, what+": every replica refuses ingress_policy_untrusted", 3*time.Minute, func() (bool, string) {
			for _, a := range addrs {
				if r := iskGet(e, "isk-other", a); r.Status == 200 {
					t.Fatalf("%s: isk-other admitted by %s: %+v", what, a, r)
				}
				if seen[a] {
					continue
				}
				r := iskGet(e, "isk-allowed", a)
				if r.Status == 403 && r.Reason == "not_allowed" {
					got := iskEventReason(t, e, r.Headers["x-request-id"])
					if got != "ingress_policy_untrusted" {
						t.Fatalf("%s: isk-allowed refused at %s with event %q, want ingress_policy_untrusted", what, a, got)
					}
					seen[a] = true
				}
			}
			return len(seen) == len(addrs), fmt.Sprint(seen)
		})
		start := time.Now()
		for i := 0; time.Since(start) < d; i++ {
			for _, pod := range []string{"isk-allowed", "isk-other"} {
				if r := iskGet(e, pod, addrs[i%len(addrs)]); !refused(r) {
					t.Fatalf("%s: %s at %s got %+v after %s, want refused", what, pod, addrs[i%len(addrs)], r, time.Since(start).Round(time.Second))
				}
			}
			time.Sleep(500 * time.Millisecond)
		}
		if after := untrustedSeen(); after <= before {
			t.Errorf("%s: boxe_decisions_total{reason=ingress_policy_untrusted} went from %v to %v", what, before, after)
		}
		eventually(t, what+": boxe-ingress not ready", 2*time.Minute, func() (bool, string) {
			out, _ := e.kubectl("-n", agentNS, "get", "pods", "-l", "app.kubernetes.io/name=boxe-ingress", "-o",
				`jsonpath={range .items[*]}{.status.containerStatuses[?(@.name=="extproc")].ready} {end}`)
			return !strings.Contains(out, "true"), out
		})
		if m := auControllerMetrics(t)["boxe_ingress_policy_schema_sentinel_invalid"]; m != 1 {
			t.Logf("%s: boxe_ingress_policy_schema_sentinel_invalid is %v (boxe-controller's view)", what, m)
		}
		t.Logf("ok: %s: refused for %s", what, time.Since(start).Round(time.Second))
	}

	normal(t, "baseline")
	baseline := specs(t)
	if len(baseline) != 2 {
		t.Fatalf("policies %v", baseline)
	}

	// The CRD without spec.sandboxSelector.matchLabels: once with its
	// preserve markers (D82: it prunes nothing), once without them, as
	// before D82.
	raw, err := os.ReadFile(crdFile)
	if err != nil {
		t.Fatal(err)
	}
	var crd map[string]any
	if err := yaml.Unmarshal(raw, &crd); err != nil {
		t.Fatal(err)
	}
	v0 := crd["spec"].(map[string]any)["versions"].([]any)[0].(map[string]any)
	sel := v0["schema"].(map[string]any)["openAPIV3Schema"].(map[string]any)["properties"].(map[string]any)["spec"].(map[string]any)["properties"].(map[string]any)["sandboxSelector"].(map[string]any)
	delete(sel["properties"].(map[string]any), "matchLabels")
	keptOut, err := yaml.Marshal(crd)
	if err != nil {
		t.Fatal(err)
	}
	keptCRD := filepath.Join(t.TempDir(), "ingresspolicies-kept.yaml")
	if err := os.WriteFile(keptCRD, keptOut, 0o600); err != nil {
		t.Fatal(err)
	}
	unpreserve(crd["spec"])
	out, err := yaml.Marshal(crd)
	if err != nil {
		t.Fatal(err)
	}
	strippedCRD := filepath.Join(t.TempDir(), "ingresspolicies-stripped.yaml")
	if err := os.WriteFile(strippedCRD, out, 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("selector-stripped-markers-kept", func(t *testing.T) {
		t.Cleanup(func() {
			if err := applyCRD(crdFile); err != nil {
				t.Errorf("restoring the IngressPolicy CRD: %v", err)
			}
			_, _ = e.kubectl("wait", "--for=condition=Established", "crd/"+iskCRD, "--timeout=60s")
		})
		if err := applyCRD(keptCRD); err != nil {
			t.Fatal(err)
		}
		e.mustKubectl("wait", "--for=condition=Established", "crd/"+iskCRD, "--timeout=60s")
		time.Sleep(5 * time.Second)
		// Nothing is pruned, on read or by a third party's write in the
		// window, and the gateway keeps deciding: the sentinel and its
		// canaries are intact.
		if got, _ := e.kubectl("-n", iskNS, "get", "ingresspolicy", "isk-never", "-o", "jsonpath={.spec.sandboxSelector.matchLabels}"); strings.TrimSpace(got) == "" {
			t.Fatal("matchLabels pruned on read under the stripped CRD with its markers")
		}
		for name := range baseline {
			e.mustKubectl("-n", iskNS, "label", "ingresspolicy", name, "--overwrite", fmt.Sprintf("boxe.dev/e2e-touch=%d", time.Now().UnixNano()))
		}
		if got := sentinelServed(); got != sentinelIntact {
			t.Errorf("the sentinel is not served intact under the stripped CRD with its markers: %s", got)
		}
		normal(t, "selector stripped, markers kept")
		if err := applyCRD(crdFile); err != nil {
			t.Fatal(err)
		}
		e.mustKubectl("wait", "--for=condition=Established", "crd/"+iskCRD, "--timeout=60s")
		normal(t, "CRD restored")
		if after := specs(t); fmt.Sprint(after) != fmt.Sprint(baseline) {
			t.Errorf("stored specs changed across the window:\n%v\nwas\n%v", after, baseline)
		}
	})

	t.Run("selector-stripped", func(t *testing.T) {
		// Restored at the end of this subtest too, so that a failure here
		// does not leave the next one under the stripped CRD.
		t.Cleanup(func() {
			if err := applyCRD(crdFile); err != nil {
				t.Errorf("restoring the IngressPolicy CRD: %v", err)
			}
			_, _ = e.kubectl("wait", "--for=condition=Established", "crd/"+iskCRD, "--timeout=60s")
		})
		if err := applyCRD(strippedCRD); err != nil {
			t.Fatal(err)
		}
		// The API server now serves isk-never selecting every Sandbox of the
		// namespace: a gateway without the guard would admit isk-other.
		eventually(t, "matchLabels pruned by the stripped CRD", time.Minute, func() (bool, string) {
			got, _ := e.kubectl("-n", iskNS, "get", "ingresspolicy", "isk-never", "-o", "jsonpath={.spec.sandboxSelector.matchLabels}")
			return strings.TrimSpace(got) == "", got
		})
		window(t, "selector stripped", 30*time.Second)
		if err := applyCRD(crdFile); err != nil {
			t.Fatal(err)
		}
		e.mustKubectl("wait", "--for=condition=Established", "crd/"+iskCRD, "--timeout=60s")
		normal(t, "CRD restored")
		if after := specs(t); fmt.Sprint(after) != fmt.Sprint(baseline) {
			t.Errorf("stored specs changed across the window:\n%v\nwas\n%v", after, baseline)
		}
	})

	t.Run("sentinel-deleted", func(t *testing.T) {
		e.mustKubectl("-n", agentNS, "delete", "ingresspolicy", "boxe-schema-sentinel", "--wait=true")
		window(t, "sentinel deleted", 15*time.Second)
		if err := restoreSentinel(); err != nil {
			t.Fatal(err)
		}
		normal(t, "sentinel re-applied")
		if after := specs(t); fmt.Sprint(after) != fmt.Sprint(baseline) {
			t.Errorf("stored specs changed across the window:\n%v\nwas\n%v", after, baseline)
		}
	})
}
