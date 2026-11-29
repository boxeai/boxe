package sandboxcli

import (
	"context"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"
	clienttesting "k8s.io/client-go/testing"
	utilexec "k8s.io/client-go/util/exec"

	"github.com/samueltorres/boxe/api/v1alpha1"
	"github.com/samueltorres/boxe/internal/ingress"
)

func getSummary(t *testing.T, w *world) Summary {
	t.Helper()
	code, out, errOut := w.run("", "get", testClaim, "-o", "json")
	if code != ExitOK {
		t.Fatalf("get: exit %d\n%s%s", code, out, errOut)
	}
	var s Summary
	if err := json.Unmarshal([]byte(out), &s); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return s
}

func hasWarning(s Summary, prefix string) bool {
	return slices.ContainsFunc(s.Warnings, func(w string) bool { return strings.HasPrefix(w, prefix) })
}

func prefixOf(format string) string {
	if i := strings.Index(format, "%"); i >= 0 {
		return format[:i]
	}
	return format
}

// TestCreateFlagSet: create has no flag that sets labels, annotations, a
// policy, a pod template or the environment: exactly these flags, none of
// which reaches the claim but --template (which only names the template).
func TestCreateFlagSet(t *testing.T) {
	f, _, _, _ := createFlags(Env{Stderr: os.Stderr})
	var got []string
	f.fs.VisitAll(func(fl *flag.Flag) { got = append(got, fl.Name) })
	slices.Sort(got)
	want := []string{"context", "ingress-domain", "kubeconfig", "n", "namespace", "no-wait", "o", "output", "template", "timeout"}
	if !slices.Equal(got, want) {
		t.Fatalf("create flags %v, want exactly %v", got, want)
	}
	for _, name := range got {
		for _, bad := range []string{"label", "annot", "polic", "selector", "env", "pod", "metadata", "set"} {
			if strings.Contains(name, bad) {
				t.Errorf("flag %q looks like it sets %s", name, bad)
			}
		}
	}
	// No flag sets labels via a -l or a key=value either: an unknown flag
	// is a usage error.
	w := newWorld(t, standard(t))
	for _, args := range [][]string{
		{"create", "x", "--template", "coding", "-l", "boxe.dev/profile=admin"},
		{"create", "x", "--template", "coding", "--labels", "boxe.dev/profile=admin"},
		{"create", "x", "--template", "coding", "--policy", "admin"},
	} {
		if code, _, _ := w.run("", args...); code != ExitUsage {
			t.Errorf("%v: exit %d, want usage error", args, code)
		}
	}
	if w.calls != 0 {
		t.Errorf("usage errors built a client %d times", w.calls)
	}
}

// The claim create writes names only the warm pool: no labels, no
// annotations (the creator stamp is the API server's), no pod metadata.
func TestCreateWritesOnlyTheTemplatesClaim(t *testing.T) {
	o := standard(t)
	// The claim does not exist yet; the fake API server gives it its UID,
	// and the pod, Sandbox and record already wait for that UID.
	o.dyn = slices.DeleteFunc(o.dyn, func(r runtime.Object) bool {
		u, ok := r.(*unstructured.Unstructured)
		return ok && u.GetKind() == "SandboxClaim"
	})
	w := newWorld(t, o)
	var created *unstructured.Unstructured
	w.dyn.PrependReactor("create", "sandboxclaims", func(a clienttesting.Action) (bool, runtime.Object, error) {
		u := a.(clienttesting.CreateAction).GetObject().(*unstructured.Unstructured)
		created = u.DeepCopy()
		u.SetUID(claimUID)
		return false, nil, nil
	})
	code, out, errOut := w.run("", "create", testClaim, "--template", "coding", "-n", testNS)
	if code != ExitOK {
		t.Fatalf("exit %d\n%s%s", code, out, errOut)
	}
	if created == nil {
		t.Fatal("no claim created")
	}
	want := map[string]any{
		"apiVersion": "extensions.agents.x-k8s.io/v1beta1", "kind": "SandboxClaim",
		"metadata": map[string]any{"name": testClaim, "namespace": testNS},
		"spec":     map[string]any{"warmPoolRef": map[string]any{"name": "coding"}},
	}
	gotJSON, _ := json.Marshal(created.Object)
	wantJSON, _ := json.Marshal(want)
	if string(gotJSON) != string(wantJSON) {
		t.Fatalf("claim %s\nwant  %s", gotJSON, wantJSON)
	}
	for _, s := range []string{"spiffe://boxe.local/ns/research/sandbox/alice-coding", "issued, serial ab12",
		"https://8080-alice-coding.research.sandboxes.internal/", "coding-agent"} {
		if !strings.Contains(out, s) {
			t.Errorf("summary lacks %q:\n%s", s, out)
		}
	}
	if strings.Contains(out, "Warnings:") {
		t.Errorf("healthy Sandbox warned:\n%s", out)
	}
}

func TestSummaryOfAHealthySandbox(t *testing.T) {
	w := newWorld(t, standard(t))
	s := getSummary(t, w)
	if len(s.Warnings) != 0 {
		t.Fatalf("warnings %v", s.Warnings)
	}
	if !s.Bound || s.Pod != sbxName || s.Node != testNode || s.Sandbox != sbxName || s.Creator != "alice" || s.Template != "coding" {
		t.Errorf("binding %+v", s)
	}
	if s.SPIFFEID != "spiffe://boxe.local/ns/research/sandbox/alice-coding" || !s.Certificate.Issued || s.Certificate.Serial != "ab12" {
		t.Errorf("identity %s %+v", s.SPIFFEID, s.Certificate)
	}
	if len(s.Labels) != 1 || s.Labels["boxe.dev/profile"] != "coding" {
		t.Errorf("selection labels %v (only boxe.dev/ keys count)", s.Labels)
	}
	if len(s.EgressPolicies) != 1 || s.EgressPolicies[0].Accepted != "True" || s.EgressPolicies[0].Source != "status" {
		t.Errorf("egress %+v", s.EgressPolicies)
	}
	if len(s.IngressPolicies) != 1 || s.IngressPolicies[0].Accepted != "True" || s.IngressPolicies[0].Source != "computed" {
		t.Errorf("ingress %+v", s.IngressPolicies)
	}
	if len(s.Hostnames) != 1 || s.Hostnames[0].Host != "8080-alice-coding.research.sandboxes.internal" ||
		!slices.Equal(s.Hostnames[0].OpenedBy, []string{"coding-agent"}) {
		t.Errorf("hostnames %+v", s.Hostnames)
	}
}

// get warns when no EgressPolicy selects the Sandbox.
func TestWarnNoEgressPolicy(t *testing.T) {
	w := newWorld(t, standard(t))
	w.setEgress(egressPol("coding", map[string]string{"boxe.dev/profile": "other"}, acceptedCond(metav1.ConditionTrue, "Accepted", "", 1)))
	s := getSummary(t, w)
	if !hasWarning(s, warnNoEgress) || len(s.EgressPolicies) != 0 {
		t.Fatalf("warnings %v egress %v", s.Warnings, s.EgressPolicies)
	}
}

// get warns when a selecting EgressPolicy is not Accepted, or has no
// condition for its current generation.
func TestWarnEgressPolicyNotAccepted(t *testing.T) {
	w := newWorld(t, standard(t))
	w.setEgress(egressPol("coding", coding(), acceptedCond(metav1.ConditionFalse, v1alpha1.ReasonConflict, "example.com:443 conflicts with team/other", 1)))
	s := getSummary(t, w)
	want := "EgressPolicy coding is not Accepted (Conflict: example.com:443 conflicts with team/other): it allows nothing"
	if !slices.Contains(s.Warnings, want) {
		t.Fatalf("warnings %v, want %q", s.Warnings, want)
	}
	if s.EgressPolicies[0].Accepted != "False" || s.EgressPolicies[0].Reason != "Conflict" {
		t.Errorf("egress %+v", s.EgressPolicies)
	}

	stale := egressPol("coding", coding(), acceptedCond(metav1.ConditionTrue, "Accepted", "", 1))
	stale.Generation = 2
	w.setEgress(stale)
	s = getSummary(t, w)
	if !hasWarning(s, prefixOf(warnEgressPending)) || s.EgressPolicies[0].Accepted != "Unknown" {
		t.Fatalf("stale status: warnings %v egress %+v", s.Warnings, s.EgressPolicies)
	}

	w.setEgress(egressPol("coding", coding(), nil))
	s = getSummary(t, w)
	if !hasWarning(s, prefixOf(warnEgressPending)) || s.EgressPolicies[0].Reason != "NoStatus" {
		t.Fatalf("no status: warnings %v egress %+v", s.Warnings, s.EgressPolicies)
	}
}

// get warns when a selecting IngressPolicy is refused by the engine, and
// when a declared port has no rule.
func TestWarnIngressPolicyNotAccepted(t *testing.T) {
	o := standard(t)
	bad := ingressPol("broken", coding(), 8080)
	bad.Spec.Rules[0].From = nil // the engine refuses a rule with no from
	o.dyn = append(o.dyn, toU(t, bad, v1alpha1.GroupVersion.String(), "IngressPolicy"))
	o.kube[0] = boundPodObj(8080, 9000)
	w := newWorld(t, o)
	s := getSummary(t, w)
	if !hasWarning(s, "IngressPolicy broken is not Accepted (Invalid: spec.rules[0].from") {
		t.Errorf("warnings %v", s.Warnings)
	}
	if !slices.Contains(s.Warnings, "port 9000: no Ingress Rule opens it") {
		t.Errorf("warnings %v", s.Warnings)
	}
	for _, h := range s.Hostnames {
		if h.Port == 8080 && !slices.Equal(h.OpenedBy, []string{"coding-agent"}) {
			t.Errorf("a refused policy opens a port: %+v", h)
		}
	}
}

// get warns when the certificate has not been issued: no record, a record
// that expired, a record for the pod's predecessor, or one boxe-node did
// not write.
func TestWarnCertificateNotIssued(t *testing.T) {
	forged := certEvent("ff", testNow.Add(time.Hour))
	forged.ReportingController = "someone/else"
	forged.Name = "forged"
	oldPod := certEvent("old", testNow.Add(time.Hour))
	oldPod.InvolvedObject.UID = "previous-pod"
	oldPod.Name = "old"
	otherNode := certEvent("node2", testNow.Add(time.Hour))
	otherNode.ReportingInstance = "boxe-worker2"
	otherNode.Name = "node2"
	for name, events := range map[string][]runtime.Object{
		"no record":         nil,
		"forged record":     {forged},
		"previous pod":      {oldPod},
		"another node":      {otherNode},
		"expired":           {certEvent("ab12", testNow.Add(-time.Minute))},
		"forged and absent": {forged, oldPod, otherNode},
	} {
		t.Run(name, func(t *testing.T) {
			o := standard(t)
			o.kube = append([]runtime.Object{boundPodObj(8080)}, events...)
			s := getSummary(t, newWorld(t, o))
			if s.Certificate.Issued {
				t.Fatalf("issued: %+v", s.Certificate)
			}
			want := "boxe-node has not recorded a Sandbox Certificate for pod " + sbxName
			if name == "expired" {
				want = "the last Sandbox Certificate recorded for pod " + sbxName + " expired at"
			}
			if !hasWarning(s, want) {
				t.Fatalf("warnings %v, want %q", s.Warnings, want)
			}
			if name != "expired" && !strings.Contains(s.SPIFFEID, unknownTrustDomain) {
				t.Errorf("SPIFFE ID %s taken from a record that is not valid", s.SPIFFEID)
			}
		})
	}
}

func TestWarnCertificateUnreadable(t *testing.T) {
	w := newWorld(t, standard(t))
	w.kube.PrependReactor("list", "events", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "events"}, "", nil)
	})
	s := getSummary(t, w)
	if s.Certificate.Known || !hasWarning(s, "cannot read the certificate record (Events in research): Forbidden") {
		t.Fatalf("%+v %v", s.Certificate, s.Warnings)
	}
}

func TestWarnNotBound(t *testing.T) {
	o := standard(t)
	o.kube = nil
	s := getSummary(t, newWorld(t, o))
	if s.Bound || !hasWarning(s, warnNotBound) || s.Certificate.Known {
		t.Fatalf("%+v", s)
	}
	// Before binding, the template's labels say which policies will apply.
	if len(s.EgressPolicies) != 1 || len(s.Hostnames) != 1 {
		t.Fatalf("template's policies and ports: %+v %+v", s.EgressPolicies, s.Hostnames)
	}
}

func TestCreateFailsWhenTheTemplateDoesNotExist(t *testing.T) {
	w := newWorld(t, standard(t))
	code, _, errOut := w.run("", "create", "x", "--template", "nosuch")
	if code != ExitFailed || !strings.Contains(errOut, `SandboxTemplate "nosuch" does not exist in namespace research`) {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	// A template no warm pool serves cannot be claimed.
	w = newWorld(t, worldOpts{dyn: []runtime.Object{templateObj("lonely", coding())}})
	code, _, errOut = w.run("", "create", "x", "--template", "lonely")
	if code != ExitFailed || !strings.Contains(errOut, "is not claimable: no SandboxWarmPool serves it") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
}

func TestCreateFailsWhenAdmissionRefuses(t *testing.T) {
	w := newWorld(t, standard(t))
	msg := `sandboxclaims.extensions.agents.x-k8s.io "x" is forbidden: ValidatingAdmissionPolicy 'boxe-creator-claim' with binding 'boxe-creator-claim' denied request: the creator stamp must name the requester`
	w.dyn.PrependReactor("create", "sandboxclaims", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewInvalid(schema.GroupKind{Group: "extensions.agents.x-k8s.io", Kind: "SandboxClaim"}, "x",
			field.ErrorList{field.Forbidden(field.NewPath("metadata"), msg)})
	})
	code, _, errOut := w.run("", "create", "x", "--template", "coding")
	if code != ExitFailed || !strings.Contains(errOut, "admission refused the claim:") || !strings.Contains(errOut, "boxe-creator-claim") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	w.dyn.PrependReactor("create", "sandboxclaims", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "extensions.agents.x-k8s.io", Resource: "sandboxclaims"}, "x",
			errorString(`User "bob" cannot create resource "sandboxclaims"`))
	})
	code, _, errOut = w.run("", "create", "x", "--template", "coding")
	if code != ExitFailed || !strings.Contains(errOut, "not allowed to create SandboxClaims in research") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	w.dyn.PrependReactor("create", "sandboxclaims", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewAlreadyExists(schema.GroupResource{Resource: "sandboxclaims"}, "x")
	})
	code, _, errOut = w.run("", "create", "x", "--template", "coding")
	if code != ExitFailed || !strings.Contains(errOut, `a SandboxClaim named "x" already exists`) {
		t.Fatalf("exit %d: %s", code, errOut)
	}
}

type errorString string

func (e errorString) Error() string { return string(e) }

func TestCreateFailsWhenTheWaitTimesOut(t *testing.T) {
	// Never bound.
	w := newWorld(t, worldOpts{dyn: []runtime.Object{templateObj("coding", coding()), poolObj("coding", "coding")}})
	code, _, errOut := w.run("", "create", "x", "--template", "coding", "--timeout", "50ms")
	if code != ExitFailed || !strings.Contains(errOut, "timed out after 50ms waiting for the claim to be bound to a Sandbox") ||
		!strings.Contains(errOut, "boxectl sandbox delete x -n research") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	// Bound, but no certificate recorded.
	o := standard(t)
	o.dyn = slices.DeleteFunc(o.dyn, func(r runtime.Object) bool {
		u, ok := r.(*unstructured.Unstructured)
		return ok && u.GetKind() == "SandboxClaim"
	})
	o.kube = []runtime.Object{boundPodObj(8080)}
	w = newWorld(t, o)
	w.dyn.PrependReactor("create", "sandboxclaims", func(a clienttesting.Action) (bool, runtime.Object, error) {
		a.(clienttesting.CreateAction).GetObject().(*unstructured.Unstructured).SetUID(claimUID)
		return false, nil, nil
	})
	code, out, errOut := w.run("", "create", testClaim, "--template", "coding", "--timeout", "50ms")
	if code != ExitFailed || !strings.Contains(errOut, "waiting for boxe-node to record the Sandbox Certificate") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if !strings.Contains(out, "boxe-node has not recorded a Sandbox Certificate") {
		t.Errorf("timeout did not print the summary with its warning:\n%s", out)
	}
}

func TestUsageErrorsNeverConnect(t *testing.T) {
	w := newWorld(t, standard(t))
	for _, args := range [][]string{
		{"create", "x"},
		{"create", "--template", "coding"},
		{"create", "Not_A_Name", "--template", "coding"},
		{"create", "x", "--template", "coding", "--timeout", "0s"},
		{"create", "x", "--template", "coding", "-o", "yaml"},
		{"get"},
		{"get", "a", "b"},
		{"get", "x", "-n", "Bad NS"},
		{"get", "x", "--ingress-domain", "nodots"},
		{"list", "extra"},
		{"exec", "x"},
		{"shell", "x", "--", "ls"},
		{"nosuch"},
		{},
	} {
		if code, _, _ := w.run("", args...); code != ExitUsage {
			t.Errorf("%v: exit %d, want %d", args, code, ExitUsage)
		}
	}
	if w.calls != 0 {
		t.Errorf("usage errors built a client %d times", w.calls)
	}
}

func TestGetNotFound(t *testing.T) {
	w := newWorld(t, standard(t))
	code, _, errOut := w.run("", "get", "nosuch")
	if code != ExitFailed || !strings.Contains(errOut, `no SandboxClaim "nosuch" in namespace research`) {
		t.Fatalf("exit %d: %s", code, errOut)
	}
}

func TestDeleteRemovesTheClaim(t *testing.T) {
	w := newWorld(t, standard(t))
	code, out, errOut := w.run("", "delete", testClaim)
	if code != ExitOK || !strings.Contains(out, "deleted") {
		t.Fatalf("exit %d: %s%s", code, out, errOut)
	}
	if _, err := w.dyn.Resource(claimGVR).Namespace(testNS).Get(context.Background(), testClaim, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("claim still there: %v", err)
	}
	code, _, errOut = w.run("", "delete", testClaim)
	if code != ExitFailed || !strings.Contains(errOut, "no SandboxClaim") {
		t.Fatalf("second delete: exit %d: %s", code, errOut)
	}
}

func TestExecRunsInTheBoundPod(t *testing.T) {
	w := newWorld(t, standard(t))
	w.exec.out = "hello\n"
	code, out, errOut := w.run("", "exec", testClaim, "-c", "side", "--", "echo", "-n", "hello")
	if code != ExitOK || out != "hello\n" {
		t.Fatalf("exit %d: %q %s", code, out, errOut)
	}
	r := w.exec.runs[0]
	if r.ns != testNS || r.pod != sbxName || r.container != "side" || !slices.Equal(r.command, []string{"echo", "-n", "hello"}) || r.stdin || r.tty {
		t.Fatalf("exec %+v", r)
	}
	// The command's exit code is boxectl's.
	w.exec.err = utilexec.CodeExitError{Err: errorString("exit 3"), Code: 3}
	if code, _, _ := w.run("", "exec", testClaim, "--", "false"); code != 3 {
		t.Fatalf("exit %d, want 3", code)
	}
	// shell: the default container, stdin passed, no TTY without a terminal.
	w.exec.err = nil
	if code, _, errOut := w.run("echo hi\n", "shell", testClaim); code != ExitOK {
		t.Fatalf("shell: exit %d %s", code, errOut)
	}
	r = w.exec.runs[len(w.exec.runs)-1]
	if r.container != "main" || !r.stdin || r.tty || !slices.Equal(r.command, shellCommand) {
		t.Fatalf("shell %+v", r)
	}
}

func TestExecRefusesAnUnboundClaim(t *testing.T) {
	o := standard(t)
	o.kube = nil
	w := newWorld(t, o)
	code, _, errOut := w.run("", "shell", testClaim)
	if code != ExitFailed || !strings.Contains(errOut, "is not bound to a running Sandbox") || len(w.exec.runs) != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
}

func TestTemplatesListsClaimableTemplatesAndTheirPolicies(t *testing.T) {
	o := standard(t)
	o.dyn = append(o.dyn, templateObj("lonely", coding()), templateObj("bare", map[string]string{"boxe.dev/profile": "bare"}, 8080),
		poolObj("bare", "bare"))
	w := newWorld(t, o)
	code, out, errOut := w.run("", "templates", "-o", "json")
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	var got Templates
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Templates) != 2 || got.Templates[0].Name != "bare" || got.Templates[1].Name != "coding" {
		t.Fatalf("templates %+v (lonely has no pool)", got.Templates)
	}
	bare, cod := got.Templates[0], got.Templates[1]
	if len(bare.EgressPolicies) != 0 || !slices.Contains(bare.Warnings, warnNoEgress) || !slices.Contains(bare.Warnings, warnNoIngress) {
		t.Errorf("bare %+v", bare)
	}
	if len(cod.EgressPolicies) != 1 || cod.EgressPolicies[0].Name != "coding" || len(cod.IngressPolicies) != 1 || len(cod.Warnings) != 0 {
		t.Errorf("coding %+v", cod)
	}
	code, out, _ = w.run("", "templates")
	if code != ExitOK || !strings.Contains(out, "Template:  bare (warm pool bare)") {
		t.Fatalf("text:\n%s", out)
	}
}

func TestList(t *testing.T) {
	o := standard(t)
	o.dyn = append(o.dyn, claimObj("pending", "uid-pending", "coding"))
	w := newWorld(t, o)
	code, out, errOut := w.run("", "list")
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[1], "alice-coding") || !strings.Contains(lines[1], "issued") ||
		!strings.HasPrefix(lines[2], "pending") || !strings.Contains(lines[2], "NotBound") {
		t.Fatalf("list:\n%s", out)
	}
}

// The hostnames and the domain check are the Ingress Gateway's own.
func TestIngressDefaults(t *testing.T) {
	if defaultIngressDomain != ingress.DefaultDomain {
		t.Fatalf("default domain %q, gateway's %q", defaultIngressDomain, ingress.DefaultDomain)
	}
	h := ingress.Host{Port: 8080, Name: "alice-coding", Namespace: "research"}
	if got := hostname(8080, "alice-coding", "research", "x.example"); got != h.String("x.example") {
		t.Fatalf("hostname %q, gateway's %q", got, h.String("x.example"))
	}
	for _, d := range []string{"sandboxes.internal", "nodots", "UPPER.case", "a..b", "x.example."} {
		if (validateDomain(d) == nil) != (ingress.ValidateDomain(d) == nil) {
			t.Errorf("%q: boxectl %v, gateway %v", d, validateDomain(d), ingress.ValidateDomain(d))
		}
	}
}

// KubeClients follows client-go's loading rules and the flags, and never
// impersonates.
func TestKubeClientsHonoursTheKubeconfigAndRefusesImpersonation(t *testing.T) {
	dir := t.TempDir()
	cfg := `apiVersion: v1
kind: Config
clusters: [{name: c, cluster: {server: "https://127.0.0.1:1"}}]
users:
- {name: alice, user: {token: t}}
- {name: viaimp, user: {token: t, as: bob}}
contexts:
- {name: one, context: {cluster: c, user: alice, namespace: team-one}}
- {name: two, context: {cluster: c, user: alice, namespace: team-two}}
- {name: imp, context: {cluster: c, user: viaimp}}
current-context: one
`
	p := filepath.Join(dir, "kubeconfig")
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := KubeClients(Conn{Kubeconfig: p})
	if err != nil || c.Namespace != "team-one" {
		t.Fatalf("current context: %v %+v", err, c)
	}
	c, err = KubeClients(Conn{Kubeconfig: p, Context: "two"})
	if err != nil || c.Namespace != "team-two" {
		t.Fatalf("--context two: %v %+v", err, c)
	}
	t.Setenv("KUBECONFIG", p)
	if c, err = KubeClients(Conn{Context: "two"}); err != nil || c.Namespace != "team-two" {
		t.Fatalf("$KUBECONFIG: %v %+v", err, c)
	}
	if _, err := KubeClients(Conn{Kubeconfig: p, Context: "imp"}); err == nil || !strings.Contains(err.Error(), "impersonates") {
		t.Fatalf("impersonating context: %v", err)
	}
	rc, _, err := RestConfig(Conn{Kubeconfig: p})
	if err != nil || rc.Impersonate.UserName != "" {
		t.Fatalf("rest config %v %+v", err, rc.Impersonate)
	}
}

var _ = corev1.PodRunning
