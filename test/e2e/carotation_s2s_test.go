//go:build e2e

// CA rotation end to end for the component CA, the token issuer serving CA
// and the ingress serving CA, each under a call from one Kata Guest to
// another through both gateways (carotation_test.go covers the Sandbox CA,
// guesttrust_test.go the interception CA).
//
// Guest A (Sandbox cars-a, boxe-worker) calls Guest B (cars-b,
// boxe-worker2) at https://8080-cars-b.<ns>.<ingress domain>/echo:
// A's Tunnel carries it to boxe-egress, which mints a Sandbox Token for A on
// boxe-identity (component mTLS) and sends the request to boxe-ingress
// (verified against the ingress serving bundle), which verifies the token
// with keys it fetched from the issuer (verified against the token issuer
// bundle) and delivers through boxe-node (component mTLS) to B. Callers in
// the test namespace (test/e2e/carotation/probe, on the control plane) see
// what a component, a relying party of the issuer and an ingress Caller see.
//
// Each CA is rotated as TestCARotation rotates the Sandbox CA: cert-manager
// issues a new root (its source Secret is deleted), and rotation Jobs with
// a short age-in and age-out add it, activate it and remove the old one,
// while the CronJob is suspended. For each:
//
//   - component CA: a Caller whose certificate came from the old root and
//     one whose certificate came from the new root are both authenticated by
//     boxe-identity during the overlap, before and after every component is
//     restarted onto the new root, and A reaches B throughout. Once the old
//     root left the bundle, boxe-identity refuses the old Caller at the
//     handshake, while the new one and A's call keep working. Every
//     component is restarted after the activation: with production ages the
//     age-out (25 hours) outlasts every component certificate (24 hours),
//     with the test's it does not.
//   - token issuer serving CA: a relying party trusting the published bundle
//     fetches the discovery document throughout; boxe-identity serves a leaf
//     from the new root as soon as it signs; boxe-ingress's key fetches (a
//     fresh handshake each) never fail; A reaches B throughout. A leaf the
//     test signs with the old root for the issuer's name verifies during the
//     overlap and is refused once the old root left the bundle.
//   - ingress serving CA: both boxe-ingress replicas are restarted and serve
//     B's name a leaf from the old root. During the overlap a Caller
//     trusting the published bundle accepts a leaf from the new root (for a
//     new name) and the old leaf, and A reaches B. Once the old root left
//     the bundle, the Caller refuses the old leaf, and so does boxe-egress
//     (restarted, so it handshakes again): A's call fails. With production
//     ages the age-out (30 minutes) outlasts every leaf (15 minutes); here
//     the old leaf outlives the old root, which is what shows the refusal.
//     Restarting boxe-ingress mints B's leaf from the new root, and A
//     reaches B again.
//
// The cluster ends on the three new roots, as after any rotation, with
// every component restarted. Namespace boxe-e2e-carots (BOXE_E2E_KEEP=1
// keeps it).
//
//	go test -tags e2e ./test/e2e/ -run TestCARotationS2S -count=1 -v -timeout 60m
package e2e

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	ctsNS     = "boxe-e2e-carots"
	ctsConfig = "e2e-carots"
	ctsProbe  = "cars-probe"
	// Long enough for one rotate Job run; the test waits on the verifiers
	// themselves for propagation before each step.
	ctsAgeIn  = 45 * time.Second
	ctsAgeOut = 45 * time.Second
	ctsIssuer = "boxe-identity-issuer.boxe-system.svc"
)

// ctsCA is one of boxe's CAs as the rotation job names it.
type ctsCA struct {
	name, source, pool string
}

type ctsPoolState struct {
	Active string
	IDs    []string
	SKI    map[string]string // CA ID -> root Subject Key ID, hex
}

func ctsReadPool(t *testing.T, ca ctsCA) ctsPoolState {
	t.Helper()
	b64 := carKubectl(t, "", "-n", carSys, "get", "secret", ca.pool, "-o", `jsonpath={.data.pool\.json}`)
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		t.Fatal(err)
	}
	var p struct {
		ActiveForSigning string
		CAs              []struct {
			ID                 string
			RootCertificateDER []byte
		}
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	s := ctsPoolState{Active: p.ActiveForSigning, SKI: map[string]string{}}
	for _, c := range p.CAs {
		root, err := x509.ParseCertificate(c.RootCertificateDER)
		if err != nil {
			t.Fatalf("pool %s, CA %s: %v", ca.pool, c.ID, err)
		}
		s.IDs = append(s.IDs, c.ID)
		s.SKI[c.ID] = hex.EncodeToString(root.SubjectKeyId)
	}
	return s
}

func ctsBundleRoots(t *testing.T, ca ctsCA) int {
	t.Helper()
	return strings.Count(carKubectl(t, "", "get", "clustertrustbundle", "boxe.dev:"+ca.name+":primary", "-o", "jsonpath={.spec.trustBundle}"), "BEGIN CERTIFICATE")
}

// ctsWriteConfig writes the rotation configuration for ca alone: the
// installed entry with the test's ages.
func ctsWriteConfig(t *testing.T, ca ctsCA) {
	t.Helper()
	var cfg struct {
		Namespace string           `json:"namespace"`
		CAs       []map[string]any `json:"cas"`
	}
	if err := json.Unmarshal([]byte(carKubectl(t, "", "-n", carSys, "get", "configmap", "boxe-ca-rotate", "-o", `jsonpath={.data.config\.json}`)), &cfg); err != nil {
		t.Fatal(err)
	}
	var entry map[string]any
	for _, c := range cfg.CAs {
		if c["name"] == ca.name {
			entry = c
		}
	}
	if entry == nil || entry["sourceSecret"] != ca.source || entry["poolSecret"] != ca.pool {
		t.Fatalf("installed rotation configuration for %s: %v", ca.name, entry)
	}
	entry["ageIn"], entry["ageOut"] = ctsAgeIn.String(), ctsAgeOut.String()
	b, _ := json.Marshal(map[string]any{"namespace": cfg.Namespace, "cas": []map[string]any{entry}})
	_, _ = carKubectlTry("", "-n", carSys, "delete", "configmap", ctsConfig, "--ignore-not-found")
	carKubectl(t, "", "-n", carSys, "create", "configmap", ctsConfig, "--from-literal=config.json="+string(b))
}

// ctsRotate runs one rotation step for ca as a Job, as the boxe-ca-rotate
// service account, and fails the test if the run fails.
func ctsRotate(t *testing.T, image string, ca ctsCA, n int) {
	t.Helper()
	name := fmt.Sprintf("e2e-carots-%d-%d", time.Now().Unix(), n)
	job := fmt.Sprintf(`apiVersion: batch/v1
kind: Job
metadata: {name: %s, namespace: %s, labels: {app.kubernetes.io/name: e2e-carots}}
spec:
  backoffLimit: 0
  ttlSecondsAfterFinished: 600
  template:
    spec:
      serviceAccountName: boxe-ca-rotate
      restartPolicy: Never
      nodeSelector: {kubernetes.io/hostname: boxe-control-plane}
      securityContext: {runAsNonRoot: true, seccompProfile: {type: RuntimeDefault}}
      containers:
      - name: rotate
        image: %s
        args: [rotate, --config=/etc/boxe-ca/config.json, --ca=%s]
        securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
        volumeMounts: [{name: config, mountPath: /etc/boxe-ca, readOnly: true}]
      volumes: [{name: config, configMap: {name: %s}}]
`, name, carSys, image, ca.name, ctsConfig)
	carKubectl(t, job, "apply", "-f", "-")
	out, err := carKubectlTry("", "-n", carSys, "wait", "--for=condition=Complete", "job/"+name, "--timeout=120s")
	logs, _ := carKubectlTry("", "-n", carSys, "logs", "job/"+name)
	t.Logf("%s rotation run %d: %s", ca.name, n, strings.TrimSpace(logs))
	if err != nil {
		t.Fatalf("%s rotation run %d did not complete: %v\n%s", ca.name, n, err, out)
	}
}

// ctsSettle finishes a rotation already under way, with the test's ages,
// and returns the settled pool.
func ctsSettle(t *testing.T, image string, ca ctsCA) ctsPoolState {
	t.Helper()
	ctsWriteConfig(t, ca)
	for n := 0; len(ctsReadPool(t, ca).IDs) != 1; n++ {
		if n > 8 {
			t.Fatalf("the %s pool did not settle to one CA: %+v", ca.name, ctsReadPool(t, ca))
		}
		ctsRotate(t, image, ca, 100+n)
		if len(ctsReadPool(t, ca).IDs) != 1 {
			time.Sleep(ctsAgeIn)
		}
	}
	return ctsReadPool(t, ca)
}

// ctsNewRoot has cert-manager issue a new root for ca and returns the old
// one's certificate and key (PEM). The key stays in the test's memory.
func ctsNewRoot(t *testing.T, ca ctsCA) (crtPEM, keyPEM []byte) {
	t.Helper()
	get := func(key string) []byte {
		b64 := carKubectl(t, "", "-n", carSys, "get", "secret", ca.source, "-o", "jsonpath={.data."+strings.ReplaceAll(key, ".", `\.`)+"}")
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
		if err != nil {
			t.Fatalf("%s %s: %v", ca.source, key, err)
		}
		return b
	}
	crtPEM, keyPEM = get("tls.crt"), get("tls.key")
	carKubectl(t, "", "-n", carSys, "delete", "secret", ca.source)
	carEventually(t, 2*time.Minute, "cert-manager issues a new "+ca.name+" root", func() (bool, string) {
		b64, err := carKubectlTry("", "-n", carSys, "get", "secret", ca.source, "-o", `jsonpath={.data.tls\.crt}`)
		if err != nil || strings.TrimSpace(b64) == "" {
			return false, "no source yet"
		}
		crt, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
		return string(crt) != string(crtPEM), "same root"
	})
	return crtPEM, keyPEM
}

// ctsAdd adds the new root (inactive) and checks the pool and bundle hold
// both roots, the old one still signing. It returns the new CA's ID and
// when it was added.
func ctsAdd(t *testing.T, image string, ca ctsCA, before ctsPoolState) (string, time.Time) {
	t.Helper()
	ctsRotate(t, image, ca, 1)
	addedAt := time.Now()
	p := ctsReadPool(t, ca)
	if p.Active != before.Active || len(p.IDs) != 2 || ctsBundleRoots(t, ca) != 2 {
		t.Fatalf("%s after the add: pool %+v, bundle %d roots; want both roots trusted and %s still signing", ca.name, p, ctsBundleRoots(t, ca), before.Active)
	}
	return p.IDs[1], addedAt
}

// ctsActivate waits out the age-in from addedAt and activates newCA.
func ctsActivate(t *testing.T, image string, ca ctsCA, newCA string, addedAt time.Time) time.Time {
	t.Helper()
	time.Sleep(time.Until(addedAt.Add(ctsAgeIn + 2*time.Second)))
	ctsRotate(t, image, ca, 2)
	activatedAt := time.Now()
	if p := ctsReadPool(t, ca); p.Active != newCA || len(p.IDs) != 2 || ctsBundleRoots(t, ca) != 2 {
		t.Fatalf("%s after the age-in: pool %+v; want %s signing, both trusted", ca.name, p, newCA)
	}
	return activatedAt
}

// ctsRemove waits out the age-out from activatedAt and removes the old root.
func ctsRemove(t *testing.T, image string, ca ctsCA, newCA string, activatedAt time.Time) {
	t.Helper()
	time.Sleep(time.Until(activatedAt.Add(ctsAgeOut + 2*time.Second)))
	ctsRotate(t, image, ca, 3)
	if p := ctsReadPool(t, ca); p.Active != newCA || len(p.IDs) != 1 || ctsBundleRoots(t, ca) != 1 {
		t.Fatalf("%s after the age-out: pool %+v, bundle %d roots; want only %s", ca.name, p, ctsBundleRoots(t, ca), newCA)
	}
}

// ctsResult is one line of the probe.
type ctsResult struct {
	OK       bool   `json:"ok"`
	Err      string `json:"err"`
	Roots    int    `json:"roots"`
	AKI      string `json:"aki"`
	Verified bool   `json:"verified"`
	Status   int    `json:"status"`
	Code     string `json:"code"`
	Reason   string `json:"reason"`
}

func ctsRun(t *testing.T, pod, stdin string, args ...string) ctsResult {
	t.Helper()
	kargs := []string{"-n", ctsNS, "exec", pod}
	if stdin != "" {
		kargs = append(kargs, "-i")
	}
	cmd := exec.Command("kubectl", append([]string{"--context", "kind-boxe"}, append(append(kargs, "--", "/app"), args...)...)...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.Output()
	var r ctsResult
	if jerr := json.Unmarshal([]byte(strings.TrimSpace(string(out))), &r); jerr != nil {
		t.Fatalf("probe %v in %s: %v %v: %q", args, pod, err, jerr, out)
	}
	return r
}

// ctsRoots waits until the bundle file in a probe pod holds want roots.
func ctsRoots(t *testing.T, pod, file string, want int) {
	t.Helper()
	carEventually(t, 3*time.Minute, fmt.Sprintf("%s holds %d root(s) in %s", pod, want, file), func() (bool, string) {
		r := ctsRun(t, pod, "", "count", "--file="+file)
		return r.OK && r.Roots == want, fmt.Sprintf("%+v", r)
	})
}

// ctsEgressRoots waits until every boxe-egress pod's file holds want roots.
func ctsEgressRoots(t *testing.T, file string, want int) {
	t.Helper()
	carEventually(t, 3*time.Minute, fmt.Sprintf("every gateway holds %d root(s) in %s", want, file), func() (bool, string) {
		pods := strings.Fields(carKubectl(t, "", "-n", carSys, "get", "pods", "-l", "app.kubernetes.io/name=boxe-egress",
			"--field-selector=status.phase=Running", "-o", "name"))
		var counts []string
		ok := len(pods) > 0
		for _, p := range pods {
			n, err := carKubectlTry("", "-n", carSys, "exec", p, "-c", "envoy", "--", "sh", "-c", "grep -c BEGIN "+file)
			n = strings.TrimSpace(n)
			counts = append(counts, p+"="+n)
			ok = ok && err == nil && n == strconv.Itoa(want)
		}
		return ok, strings.Join(counts, " ")
	})
}

// ctsCall is A's request to B through both gateways: the HTTP status A's
// Guest got (0 when the request failed) and agent.py's output.
func ctsCall(host string) (int, string) {
	out, _ := carKubectlTry("", "-n", ctsNS, "exec", "cars-a", "-c", "agent", "--", "python3", "/s2s/agent.py", "get", "https://"+host+"/echo")
	m, err := s2sParse(out)
	if err != nil {
		return 0, out
	}
	f, _ := m["status"].(float64)
	return int(f), strings.TrimSpace(out)
}

func ctsReaches(t *testing.T, host, when string) {
	t.Helper()
	carEventually(t, 3*time.Minute, "A reaches B "+when, func() (bool, string) {
		code, out := ctsCall(host)
		return code == 200, out
	})
}

// ctsRestart restarts the workloads and waits for their rollouts.
func ctsRestart(t *testing.T, workloads ...string) {
	t.Helper()
	for _, w := range workloads {
		carKubectl(t, "", "-n", carSys, "rollout", "restart", w)
	}
	for _, w := range workloads {
		carKubectl(t, "", "-n", carSys, "rollout", "status", w, "--timeout=300s")
	}
}

// ctsComponentWorkloads lists the install's Deployments and DaemonSets
// whose pods hold a component certificate.
func ctsComponentWorkloads(t *testing.T) []string {
	t.Helper()
	var list struct {
		Items []struct {
			Kind     string
			Metadata struct{ Name string }
			Spec     struct {
				Template struct {
					Spec struct {
						Volumes []struct {
							Projected *struct {
								Sources []struct {
									PodCertificate *struct{ SignerName string }
								}
							}
						}
					}
				}
			}
		}
	}
	if err := json.Unmarshal([]byte(carKubectl(t, "", "-n", carSys, "get", "deploy,ds", "-o", "json")), &list); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, it := range list.Items {
		has := false
		for _, v := range it.Spec.Template.Spec.Volumes {
			if v.Projected == nil {
				continue
			}
			for _, s := range v.Projected.Sources {
				has = has || (s.PodCertificate != nil && s.PodCertificate.SignerName == "boxe.dev/component-identity")
			}
		}
		if has {
			out = append(out, strings.ToLower(it.Kind)+"/"+it.Metadata.Name)
		}
	}
	return out
}

// ctsProbePod starts a probe pod in the test namespace and waits for it.
func ctsProbePod(t *testing.T, name string) {
	t.Helper()
	carKubectl(t, fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata: {name: %s, namespace: %s}
spec:
  serviceAccountName: %s
  nodeSelector: {kubernetes.io/hostname: boxe-control-plane}
  tolerations: [{key: node-role.kubernetes.io/control-plane, operator: Exists, effect: NoSchedule}]
  terminationGracePeriodSeconds: 1
  securityContext: {runAsNonRoot: true, runAsUser: 65532, seccompProfile: {type: RuntimeDefault}}
  containers:
  - name: probe
    image: localhost:5001/boxe/e2e-carprobe:dev
    imagePullPolicy: IfNotPresent
    args: [serve]
    resources: {limits: {memory: 64Mi}}
    securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
    volumeMounts:
    - {name: id, mountPath: /var/run/boxe-id, readOnly: true}
    - {name: trust, mountPath: /var/run/trust, readOnly: true}
  volumes:
  - name: id
    projected:
      sources:
      - podCertificate: {signerName: boxe.dev/component-identity, keyType: ECDSAP256, credentialBundlePath: credentialbundle.pem}
      - clusterTrustBundle: {signerName: boxe.dev/component-identity, labelSelector: {}, path: ca.pem}
  - name: trust
    projected:
      sources:
      - clusterTrustBundle: {signerName: boxe.dev/token-issuer, labelSelector: {}, path: issuer-ca.pem}
      - clusterTrustBundle: {signerName: boxe.dev/ingress-serving, labelSelector: {}, path: ingress-ca.pem}
`, name, ctsNS, ctsProbe), "apply", "-f", "-")
	carKubectl(t, "", "-n", ctsNS, "wait", "pod/"+name, "--for=condition=Ready", "--timeout=120s")
}

// ctsForgedLeaf signs a serving leaf for name with the CA given as PEM, and
// returns the leaf and its key as one PEM document.
func ctsForgedLeaf(t *testing.T, caCrtPEM, caKeyPEM []byte, name string) string {
	t.Helper()
	cb, _ := pem.Decode(caCrtPEM)
	kb, _ := pem.Decode(caKeyPEM)
	if cb == nil || kb == nil {
		t.Fatal("the old root's certificate or key is not PEM")
	}
	caCrt, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	caKey, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		DNSNames:     []string{name},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, caCrt, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})) +
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}))
}

// ctsMetric sums a metric over the boxe-ingress pods' extproc containers.
func ctsMetric(t *testing.T, name string) float64 {
	t.Helper()
	sum := 0.0
	for _, p := range strings.Fields(carKubectl(t, "", "-n", carSys, "get", "pods", "-l", "app.kubernetes.io/name=boxe-ingress",
		"--field-selector=status.phase=Running", "-o", "jsonpath={.items[*].metadata.name}")) {
		body := carKubectl(t, "", "get", "--raw", fmt.Sprintf("/api/v1/namespaces/%s/pods/%s:9091/proxy/metrics", carSys, p))
		for _, l := range strings.Split(body, "\n") {
			if !strings.HasPrefix(l, name+" ") && !strings.HasPrefix(l, name+"{") {
				continue
			}
			if v, err := strconv.ParseFloat(l[strings.LastIndexByte(l, ' ')+1:], 64); err == nil {
				sum += v
			}
		}
	}
	return sum
}

// Disruptive, runs alone: suspends the CronJob boxe-ca-rotate, rotates the
// component, token issuer and ingress serving CAs, and restarts every
// component.
func TestCARotationS2S(t *testing.T) {
	image := strings.TrimSpace(carKubectl(t, "", "-n", carSys, "get", "cronjob", "boxe-ca-rotate", "-o",
		"jsonpath={.spec.jobTemplate.spec.template.spec.containers[0].image}"))
	var rotateCfg struct {
		CAs []map[string]any `json:"cas"`
	}
	if err := json.Unmarshal([]byte(carKubectl(t, "", "-n", carSys, "get", "configmap", "boxe-ca-rotate", "-o", `jsonpath={.data.config\.json}`)), &rotateCfg); err != nil {
		t.Fatal(err)
	}
	domain := ""
	for _, c := range rotateCfg.CAs {
		if c["name"] == "ingress-serving" {
			domain, _ = c["ingressDomain"].(string)
		}
	}
	if domain == "" {
		t.Fatal("no ingress domain in the rotation configuration")
	}
	hostB := "8080-cars-b." + ctsNS + "." + domain

	// The probe image.
	bin := t.TempDir()
	build := exec.Command("go", "build", "-o", filepath.Join(bin, "e2e-carprobe"), "./test/e2e/carotation/probe")
	build.Dir = dlRoot
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+runtime.GOARCH)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the probe: %v\n%s", err, out)
	}
	push := exec.Command("bash", "-c", fmt.Sprintf(`set -e; eval "$(hack/env.sh)"
docker build -q --build-arg CMD=e2e-carprobe -t boxe/e2e-carprobe:dev -f Dockerfile %s >/dev/null
hack/image-push.sh boxe/e2e-carprobe:dev`, bin))
	push.Dir = dlRoot
	if out, err := push.CombinedOutput(); err != nil {
		t.Fatalf("pushing the probe image: %v\n%s", err, out)
	}

	carKubectl(t, "", "-n", carSys, "patch", "cronjob", "boxe-ca-rotate", "-p", `{"spec":{"suspend":true}}`)
	t.Cleanup(func() {
		_, _ = carKubectlTry("", "-n", carSys, "patch", "cronjob", "boxe-ca-rotate", "-p", `{"spec":{"suspend":false}}`)
		_, _ = carKubectlTry("", "-n", carSys, "delete", "configmap", ctsConfig, "--ignore-not-found")
		if os.Getenv("BOXE_E2E_KEEP") == "" {
			_, _ = carKubectlTry("", "delete", "namespace", ctsNS, "--ignore-not-found", "--wait=false")
		}
	})

	// The two Guests, their policies and the Caller.
	_, _ = carKubectlTry("", "delete", "namespace", ctsNS, "--ignore-not-found", "--wait=true", "--timeout=180s")
	e2eCreateTeamNS(t, ctsNS)
	carKubectl(t, "", "-n", ctsNS, "create", "configmap", "s2s-agent", "--from-file=agent.py="+filepath.Join(dlRoot, "test/e2e/s2s/agent.py"))
	// A Guest is a template, an empty warm pool and a claim of its name,
	// applied as boxe-controller (backend_test.go).
	guest := func(name, node, profile string) string {
		return fmt.Sprintf(`apiVersion: extensions.agents.x-k8s.io/v1beta1
kind: SandboxWarmPool
metadata: {name: %[1]s, namespace: %[4]s}
spec: {replicas: 0, sandboxTemplateRef: {name: %[1]s}}
---
apiVersion: extensions.agents.x-k8s.io/v1beta1
kind: SandboxClaim
metadata: {name: %[1]s, namespace: %[4]s}
spec: {warmPoolRef: {name: %[1]s}}
---
apiVersion: extensions.agents.x-k8s.io/v1beta1
kind: SandboxTemplate
metadata: {name: %[1]s, namespace: %[4]s}
spec:
  networkPolicyManagement: Unmanaged
  podTemplate:
    metadata: {labels: {boxe.dev/profile: %[3]s}}
    spec:
      runtimeClassName: kata-qemu
      automountServiceAccountToken: false
      enableServiceLinks: false
      nodeSelector: {kubernetes.io/hostname: %[2]s}
      tolerations:
      - {key: boxe.dev/sandbox-node, operator: Exists}
      - {key: boxe.dev/not-enforcing, operator: Exists}
      terminationGracePeriodSeconds: 0
      containers:
      - name: agent
        image: python:3.13-alpine
        command: [python3, -u, /s2s/agent.py, serve]
        ports: [{containerPort: 8080}]
        resources: {limits: {memory: 256Mi}}
        readinessProbe:
          exec: {command: [sh, -c, "test -s /trust/mitm.pem"]}
          periodSeconds: 2
        volumeMounts:
        - {name: agent, mountPath: /s2s, readOnly: true}
        - {name: trust, mountPath: /trust, readOnly: true}
      volumes:
      - {name: agent, configMap: {name: s2s-agent}}
      - name: trust
        projected:
          sources:
          - clusterTrustBundle: {signerName: boxe.dev/egress-mitm, labelSelector: {}, path: mitm.pem}
`, name, node, profile, ctsNS)
	}
	carKubectl(t, guest("cars-a", "boxe-worker", "e2e-carots-caller")+"---\n"+guest("cars-b", "boxe-worker2", "e2e-carots-target")+fmt.Sprintf(`---
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: EgressPolicy
metadata: {name: cars-a, namespace: %[1]s}
spec:
  sandboxSelector: {matchLabels: {boxe.dev/profile: e2e-carots-caller}}
  rules:
  - https:
      hosts: [%[2]s]
      routes: [{methods: [GET], paths: [/echo]}]
      effects:
        sandboxToken: {audience: boxe-ingress}
---
apiVersion: boxe.boxeai.github.io/v1alpha1
kind: IngressPolicy
metadata: {name: cars-b, namespace: %[1]s}
spec:
  sandboxSelector: {matchLabels: {boxe.dev/profile: e2e-carots-target}}
  rules:
  - ports: [8080]
    from:
    - sandboxes: {matchLabels: {boxe.dev/profile: e2e-carots-caller}}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: %[3]s, namespace: %[1]s}
`, ctsNS, hostB, ctsProbe), append(asBoxeController, "apply", "-f", "-")...)
	for _, p := range []string{"cars-a", "cars-b"} {
		carEventually(t, 5*time.Minute, "pod "+p+" exists", func() (bool, string) {
			out, err := carKubectlTry("", "-n", ctsNS, "get", "pod", p, "-o", "name")
			return err == nil, out
		})
		carKubectl(t, "", "-n", ctsNS, "wait", "pod/"+p, "--for=condition=Ready", "--timeout=300s")
	}
	uidA := strings.TrimSpace(carKubectl(t, "", "-n", ctsNS, "get", "sandboxes.agents.x-k8s.io", "cars-a", "-o", "jsonpath={.metadata.uid}"))
	ctsProbePod(t, "cars-probe")
	ctsReaches(t, hostB, "through both gateways")

	t.Run("component CA", func(t *testing.T) {
		ca := ctsCA{"component-identity", "boxe-podcert-ca-source", "boxe-podcert-ca"}
		before := ctsSettle(t, image, ca)
		oldSKI := before.SKI[before.Active]
		// authenticated: boxe-identity accepted the Caller's certificate
		// at the handshake and refused it only as no token minter.
		mint := func(pod string) ctsResult {
			return ctsRun(t, pod, "", "mint", "--namespace="+ctsNS, "--sandbox-name=cars-a", "--sandbox-uid="+uidA)
		}
		authenticated := func(pod, when string) {
			t.Helper()
			carEventually(t, time.Minute, pod+" is authenticated by boxe-identity "+when, func() (bool, string) {
				r := mint(pod)
				return r.Code == "PermissionDenied" && r.Reason == "CALLER_NOT_TOKEN_MINTER", fmt.Sprintf("%+v", r)
			})
		}
		// A Caller with a certificate from the old root.
		ctsProbePod(t, "cars-old")
		if r := ctsRun(t, "cars-old", "", "leaf"); r.AKI != oldSKI {
			t.Fatalf("cars-old's certificate is not from the signing root %s: %+v", before.Active, r)
		}
		authenticated("cars-old", "before the rotation")

		ctsNewRoot(t, ca)
		newCA, addedAt := ctsAdd(t, image, ca, before)
		ctsRoots(t, "cars-old", "/var/run/boxe-id/ca.pem", 2)
		ctsEgressRoots(t, "/var/run/boxe-id/ca.pem", 2)
		authenticated("cars-old", "with the new root added")
		ctsReaches(t, hostB, "with the new component root added")

		activatedAt := ctsActivate(t, image, ca, newCA, addedAt)
		newSKI := ctsReadPool(t, ca).SKI[newCA]
		// A Caller with a certificate from the new root, against
		// components that still hold the old root's.
		carEventually(t, 2*time.Minute, "a new pod gets a certificate from the new root", func() (bool, string) {
			_, _ = carKubectlTry("", "-n", ctsNS, "delete", "pod", "cars-new", "--ignore-not-found", "--wait=true")
			ctsProbePod(t, "cars-new")
			r := ctsRun(t, "cars-new", "", "leaf")
			return r.AKI == newSKI, fmt.Sprintf("%+v", r)
		})
		authenticated("cars-new", "on the old root's certificate")
		ctsReaches(t, hostB, "with the new component root signing")

		// Every component onto the new root. With production ages the
		// age-out outlasts their certificates; here they are restarted.
		workloads := ctsComponentWorkloads(t)
		t.Logf("restarting %v", workloads)
		if len(workloads) < 4 {
			t.Fatalf("component workloads %v: want at least boxe-node, boxe-identity, boxe-egress and boxe-ingress", workloads)
		}
		ctsRestart(t, workloads...)
		ctsReaches(t, hostB, "with every component on the new root")
		authenticated("cars-old", "on the new root's certificate")
		authenticated("cars-new", "on the new root's certificate")

		// The old root leaves; a certificate from it is refused at the
		// handshake.
		ctsRemove(t, image, ca, newCA, activatedAt)
		ctsRoots(t, "cars-new", "/var/run/boxe-id/ca.pem", 1)
		ctsEgressRoots(t, "/var/run/boxe-id/ca.pem", 1)
		carEventually(t, 2*time.Minute, "boxe-identity refuses the old root's certificate at the handshake", func() (bool, string) {
			r := mint("cars-old")
			return r.Code == "Unavailable", fmt.Sprintf("%+v", r)
		})
		authenticated("cars-new", "after the old root left")
		ctsReaches(t, hostB, "after the old component root left")
	})

	t.Run("token issuer serving CA", func(t *testing.T) {
		ca := ctsCA{"token-issuer", "boxe-identity-issuer-ca-source", "boxe-identity-issuer-ca"}
		before := ctsSettle(t, image, ca)
		oldSKI := before.SKI[before.Active]
		bundle := "/var/run/trust/issuer-ca.pem"
		fetch := func() ctsResult {
			return ctsRun(t, "cars-probe", "", "tls", "--addr="+ctsIssuer+":443", "--server-name="+ctsIssuer, "--ca="+bundle,
				"--path=/.well-known/openid-configuration")
		}
		fetches := func(aki, when string) {
			t.Helper()
			carEventually(t, 2*time.Minute, "a relying party fetches the discovery document "+when, func() (bool, string) {
				r := fetch()
				return r.OK && r.Verified && r.AKI == aki, fmt.Sprintf("%+v", r)
			})
		}
		fetches(oldSKI, "before the rotation")
		keyErrors := ctsMetric(t, "boxe_ingress_token_key_fetch_errors_total")

		oldCrt, oldKey := ctsNewRoot(t, ca)
		forged := ctsForgedLeaf(t, oldCrt, oldKey, ctsIssuer)
		forgedCheck := func() ctsResult {
			return ctsRun(t, "cars-probe", forged, "forged", "--server-name="+ctsIssuer, "--ca="+bundle)
		}
		newCA, addedAt := ctsAdd(t, image, ca, before)
		ctsRoots(t, "cars-probe", bundle, 2)
		fetches(oldSKI, "with the new root added")

		activatedAt := ctsActivate(t, image, ca, newCA, addedAt)
		newSKI := ctsReadPool(t, ca).SKI[newCA]
		fetches(newSKI, "from a leaf of the new root once it signs")
		if r := forgedCheck(); !r.Verified || r.AKI != oldSKI {
			t.Fatalf("a leaf of the old root, still trusted, was refused: %+v", r)
		}
		ctsReaches(t, hostB, "with the new issuer root signing")

		ctsRemove(t, image, ca, newCA, activatedAt)
		ctsRoots(t, "cars-probe", bundle, 1)
		fetches(newSKI, "after the old root left")
		if r := forgedCheck(); r.Verified || r.AKI != oldSKI || !strings.Contains(r.Err, "unknown authority") {
			t.Fatalf("a leaf of the removed root: %+v; want it refused as signed by an unknown authority", r)
		}
		t.Log("a leaf of the removed root is refused")
		// boxe-ingress fetches the keys every minute, each time with a new
		// handshake against its mounted bundle: let it fetch at least once
		// more on the new bundle, then none of its fetches may have failed.
		time.Sleep(70 * time.Second)
		if got := ctsMetric(t, "boxe_ingress_token_key_fetch_errors_total"); got != keyErrors {
			t.Fatalf("boxe-ingress's issuer key fetches failed during the rotation: %v failures, %v before", got, keyErrors)
		}
		if n := ctsMetric(t, "boxe_ingress_token_keys"); n == 0 {
			t.Fatal("boxe-ingress holds no issuer keys after the rotation")
		}
		ctsReaches(t, hostB, "after the old issuer root left")
	})

	t.Run("ingress serving CA", func(t *testing.T) {
		ca := ctsCA{"ingress-serving", "boxe-ingress-serving-ca-source", "boxe-ingress-serving-ca"}
		before := ctsSettle(t, image, ca)
		oldSKI := before.SKI[before.Active]
		bundle := "/var/run/trust/ingress-ca.pem"
		egressBundle := "/var/run/boxe-egress/ingress-ca/ca.pem"
		// Fresh replicas, each of which then mints B's leaf from the old
		// root as a Caller connects to it.
		ctsRestart(t, "deploy/boxe-ingress")
		replicas := func() []string {
			return strings.Fields(carKubectl(t, "", "-n", carSys, "get", "pods", "-l", "app.kubernetes.io/name=boxe-ingress",
				"--field-selector=status.phase=Running", "-o", "jsonpath={.items[*].status.podIP}"))
		}
		handshake := func(ip, name string) ctsResult {
			return ctsRun(t, "cars-probe", "", "tls", "--addr="+ip+":8443", "--server-name="+name, "--ca="+bundle)
		}
		// serves waits until every replica serves name a leaf of the root
		// with Subject Key ID aki. A name with %d is a new name on each
		// attempt: a leaf minted before the replica reloaded the pool would
		// be reused for that name for 5 minutes.
		attempt := 0
		serves := func(name, aki string, verified bool, when string) {
			t.Helper()
			carEventually(t, 2*time.Minute, fmt.Sprintf("every replica serves %s a leaf %s, verified=%v, %s", name, aki, verified, when), func() (bool, string) {
				ips := replicas()
				ok := len(ips) > 1
				var got []string
				attempt++
				n := name
				if strings.Contains(name, "%d") {
					n = fmt.Sprintf(name, attempt)
				}
				for _, ip := range ips {
					r := handshake(ip, n)
					got = append(got, fmt.Sprintf("%s: %+v", ip, r))
					ok = ok && r.AKI == aki && r.Verified == verified
				}
				return ok, strings.Join(got, "; ")
			})
		}
		serves(hostB, oldSKI, true, "before the rotation")
		ctsReaches(t, hostB, "before the ingress rotation")

		ctsNewRoot(t, ca)
		newCA, addedAt := ctsAdd(t, image, ca, before)
		ctsRoots(t, "cars-probe", bundle, 2)
		ctsEgressRoots(t, egressBundle, 2)
		ctsReaches(t, hostB, "with the new ingress root added")

		activatedAt := ctsActivate(t, image, ca, newCA, addedAt)
		newSKI := ctsReadPool(t, ca).SKI[newCA]
		// A name no replica certified yet gets a leaf of the new root,
		// which the Caller accepts; B's leaf, from the old root, is still
		// served and accepted, by the Caller and by boxe-egress.
		serves("8080-cars-new%d."+ctsNS+"."+domain, newSKI, true, "for a new name once the new root signs")
		serves(hostB, oldSKI, true, "for B after the new root signs")
		ctsReaches(t, hostB, "on the old root's leaf with the new ingress root signing")

		// The old root leaves. B's leaf, still served, is refused: by the
		// Caller, and by boxe-egress once restarted, so it handshakes again
		// (a connection made before is not checked again).
		ctsRemove(t, image, ca, newCA, activatedAt)
		ctsRoots(t, "cars-probe", bundle, 1)
		ctsEgressRoots(t, egressBundle, 1)
		serves(hostB, oldSKI, false, "after the old root left")
		ctsRestart(t, "deploy/boxe-egress")
		carEventually(t, 3*time.Minute, "boxe-egress refuses B's leaf from the removed root", func() (bool, string) {
			code, out := ctsCall(hostB)
			return code == 503, out
		})

		// A new leaf for B, from the new root.
		ctsRestart(t, "deploy/boxe-ingress")
		serves(hostB, newSKI, true, "after boxe-ingress restarted")
		ctsReaches(t, hostB, "on the new root's leaf")
	})
}
