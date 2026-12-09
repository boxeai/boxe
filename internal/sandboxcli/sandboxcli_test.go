package sandboxcli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation/field"
	clienttesting "k8s.io/client-go/testing"
	utilexec "k8s.io/client-go/util/exec"

	"github.com/boxeai/boxe/api/v1alpha1"
	"github.com/boxeai/boxe/internal/ingress"
)

// getSummary is the summary boxe-controller computes from the standard
// claim, under the install's published settings, for the boxe Sandbox's
// status.
func getSummary(t *testing.T, w *world) Summary {
	t.Helper()
	c := &Clients{Kube: w.kube, Dynamic: w.dyn}
	o, err := c.gather(context.Background(), testNS, testClaim)
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	return Summarize(o, ReadSite(context.Background(), c), testNow)
}

// cliSummary is what boxectl sandbox get -o json prints for the boxe
// Sandbox named testClaim.
func cliSummary(t *testing.T, w *world) Summary {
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

// TestCreateFlagSet: create has no flag that sets labels, annotations,
// security, a policy or a pod template: exactly these flags, each a field
// of the boxe Sandbox's spec (--port is spec.ports) or a client
// setting.
func TestCreateFlagSet(t *testing.T) {
	f, _ := createFlags(Env{Stderr: os.Stderr})
	var got []string
	f.fs.VisitAll(func(fl *flag.Flag) { got = append(got, fl.Name) })
	slices.Sort(got)
	want := []string{"class", "context", "cpu", "entrypoint", "env", "image", "kubeconfig", "memory", "n", "namespace", "no-wait", "o", "output", "port", "timeout"}
	if !slices.Equal(got, want) {
		t.Fatalf("create flags %v, want exactly %v", got, want)
	}
	for _, name := range got {
		for _, bad := range []string{"label", "annot", "polic", "selector", "secur", "privil", "pod", "metadata", "set", "template"} {
			if strings.Contains(name, bad) {
				t.Errorf("flag %q looks like it sets %s", name, bad)
			}
		}
	}
	// No flag sets labels via a -l or a key=value either: an unknown flag
	// is a usage error.
	w := newWorld(t, standard(t))
	for _, args := range [][]string{
		{"create", "x", "--class", "coding", "-l", "boxe.dev/profile=admin"},
		{"create", "x", "--class", "coding", "--labels", "boxe.dev/profile=admin"},
		{"create", "x", "--class", "coding", "--policy", "admin"},
		{"create", "x", "--class", "coding", "--port", "0"},
		{"create", "x", "--class", "coding", "--port", "65536"},
		{"create", "x", "--class", "coding", "--port", "http"},
		{"create", "x", "--template", "coding"},
		{"create", "x", "--class", "coding", "--env", "NOEQUALS"},
	} {
		if code, _, _ := w.run("", args...); code != ExitUsage {
			t.Errorf("%v: exit %d, want usage error", args, code)
		}
	}
	if w.calls != 0 {
		t.Errorf("usage errors built a client %d times", w.calls)
	}
}

// fakeController answers a boxe Sandbox create the way boxe-controller
// would, at once: with status st (nil: no status, as before it reports).
func fakeController(w *world, st *v1alpha1.SandboxStatus, created **unstructured.Unstructured) {
	w.dyn.PrependReactor("create", "sandboxes", func(a clienttesting.Action) (bool, runtime.Object, error) {
		if a.GetResource() != BoxeSandboxGVR {
			return false, nil, nil
		}
		u := a.(clienttesting.CreateAction).GetObject().(*unstructured.Unstructured)
		if created != nil {
			*created = u.DeepCopy()
		}
		if st != nil {
			m, _ := runtime.DefaultUnstructuredConverter.ToUnstructured(st)
			u.Object["status"] = m
		}
		return false, nil, nil
	})
}

// create writes a boxe Sandbox naming only the class: no labels, no
// annotations (the creator stamp is the API server's), no pod metadata,
// and never a claim.
func TestCreateWritesOnlyTheClassSandbox(t *testing.T) {
	w := newWorld(t, standard(t))
	st := readyStatus(t)
	var created *unstructured.Unstructured
	fakeController(w, &st, &created)
	w.dyn.PrependReactor("create", "sandboxclaims", func(clienttesting.Action) (bool, runtime.Object, error) {
		t.Error("boxectl created a SandboxClaim")
		return true, nil, errorString("no")
	})
	code, out, errOut := w.run("", "create", "x", "--class", "coding", "-n", testNS)
	if code != ExitOK {
		t.Fatalf("exit %d\n%s%s", code, out, errOut)
	}
	if created == nil {
		t.Fatal("no Sandbox created")
	}
	want := map[string]any{
		"apiVersion": "boxe.boxeai.github.io/v1alpha1", "kind": "Sandbox",
		"metadata": map[string]any{"name": "x", "namespace": testNS},
		"spec":     map[string]any{"className": "coding"},
	}
	gotJSON, _ := json.Marshal(created.Object)
	wantJSON, _ := json.Marshal(want)
	if string(gotJSON) != string(wantJSON) {
		t.Fatalf("Sandbox %s\nwant    %s", gotJSON, wantJSON)
	}
	for _, s := range []string{"Phase:        Ready", "spiffe://boxe.local/ns/research/sandbox/alice-coding", "issued, serial ab12",
		"https://8080-alice-coding.research.sandboxes.internal/", "coding-agent"} {
		if !strings.Contains(out, s) {
			t.Errorf("summary lacks %q:\n%s", s, out)
		}
	}
	if strings.Contains(out, "Warnings:") {
		t.Errorf("healthy Sandbox warned:\n%s", out)
	}
}

// Every choice create offers lands in the spec, and nowhere else.
func TestCreateWritesTheChoices(t *testing.T) {
	w := newWorld(t, standard(t))
	var created *unstructured.Unstructured
	st := readyStatus(t)
	fakeController(w, &st, &created)
	code, out, errOut := w.run("", "create", "y", "--class", "coding", "--image", "ghcr.io/acme/agent:1", "--env", "MODEL=sonnet",
		"--env", "EMPTY=", "--memory", "512Mi", "--cpu", "500m", "--port", "8080", "--port", "22", "--entrypoint", "/bin/sh", "--", "-c", "sleep infinity")
	if code != ExitOK {
		t.Fatalf("exit %d\n%s%s", code, out, errOut)
	}
	got, _ := json.Marshal(created.Object["spec"])
	want := `{"args":["-c","sleep infinity"],"className":"coding","command":["/bin/sh"],"env":[{"name":"MODEL","value":"sonnet"},{"name":"EMPTY"}],"image":"ghcr.io/acme/agent:1","ports":[8080,22],"resources":{"cpu":"500m","memory":"512Mi"}}`
	if string(got) != want {
		t.Fatalf("spec %s\nwant %s", got, want)
	}
	if len(created.GetLabels()) != 0 || len(created.GetAnnotations()) != 0 {
		t.Fatalf("metadata %v", created.Object["metadata"])
	}
}

// What the class does not allow is refused before anything is written,
// with the reason boxe-controller would give.
func TestCreateRefusesWhatTheClassDoesNotAllow(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--class", "nosuch"}, `SandboxClass "nosuch" does not exist (boxectl sandbox classes -n research lists the ones you may use)`},
		{[]string{"--class", "coding", "--image", "docker.io/library/python:3"}, "ImageNotAllowed: image docker.io/library/python:3 is not allowed by SandboxClass coding"},
		{[]string{"--class", "coding", "--memory", "2Gi"}, "ResourcesNotAllowed: resources.memory 2Gi is above SandboxClass coding's memory 1Gi"},
		{[]string{"--class", "coding", "--cpu", "2"}, "ResourcesNotAllowed: resources.cpu 2 is above SandboxClass coding's cpu 1, its default, as it sets no max"},
		{[]string{"--class", "coding", "--env", "MODE=root"}, "EnvNotAllowed: env MODE is set by SandboxClass coding"},
		{[]string{"--class", "coding", "--env", "SSL_CERT_FILE=/x"}, "EnvNotAllowed: env SSL_CERT_FILE is set by boxe"},
	} {
		w := newWorld(t, standard(t))
		w.dyn.PrependReactor("create", "sandboxes", func(clienttesting.Action) (bool, runtime.Object, error) {
			t.Errorf("%v: a Sandbox was written", tc.args)
			return true, nil, errorString("no")
		})
		code, _, errOut := w.run("", append([]string{"create", "x"}, tc.args...)...)
		if code != ExitFailed || !strings.Contains(errOut, tc.want) {
			t.Errorf("%v: exit %d: %s, want %q", tc.args, code, errOut, tc.want)
		}
	}
	// A class the user may not read is left to boxe-controller.
	w := newWorld(t, standard(t))
	w.dyn.PrependReactor("get", "sandboxclasses", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(ClassGVR.GroupResource(), "coding", errorString("no"))
	})
	st := readyStatus(t)
	fakeController(w, &st, nil)
	if code, out, errOut := w.run("", "create", "x", "--class", "coding", "--image", "anything:1"); code != ExitOK {
		t.Errorf("an unreadable class: exit %d %s%s", code, out, errOut)
	}
}

// get, list and exec read a boxe Sandbox's status, and need no rights on
// claims.
func TestBoxeSandboxReadFromStatus(t *testing.T) {
	o := standard(t)
	o.dyn = append(o.dyn, boxeObj(t, readyStatus(t)))
	w := newWorld(t, o)
	w.dyn.PrependReactor("*", "sandboxclaims", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(claimGVR.GroupResource(), "", errorString("no rights on claims"))
	})
	s := cliSummary(t, w)
	if s.Kind != KindBoxeSandbox || s.Phase != "Ready" || !s.Bound || !s.Certificate.Issued || len(s.Warnings) != 0 ||
		s.SPIFFEID != "spiffe://boxe.local/ns/research/sandbox/alice-coding" || len(s.EgressPolicies) != 1 || len(s.IngressPolicies) != 1 {
		t.Fatalf("%+v", s)
	}
	code, out, errOut := w.run("", "list")
	if code != ExitOK || !strings.Contains(out, "alice-coding") || strings.Count(strings.TrimSpace(out), "\n") != 1 {
		t.Fatalf("list: exit %d\n%s%s", code, out, errOut)
	}
	if code, _, errOut := w.run("", "exec", testClaim, "--", "true"); code != ExitOK || w.exec.runs[0].pod != sbxName {
		t.Fatalf("exec: exit %d %s %+v", code, errOut, w.exec.runs)
	}
}

// A status that has expired since it was written, is for an older
// generation, or is missing, is not shown as wired.
func TestBoxeSandboxStatusOnlyTakesAway(t *testing.T) {
	st := readyStatus(t)
	past := metav1.NewTime(testNow.Add(-time.Minute))
	st.Certificate.NotAfter = &past
	w := newWorld(t, worldOpts{dyn: []runtime.Object{boxeObj(t, st)}})
	s := cliSummary(t, w)
	if s.Certificate.Issued || !hasWarning(s, prefixOf(warnCertExpired)) || ready(s) {
		t.Fatalf("expired: %+v", s)
	}
	u := boxeObj(t, readyStatus(t))
	u.SetGeneration(2)
	s = cliSummary(t, newWorld(t, worldOpts{dyn: []runtime.Object{u}}))
	if s.Certificate.Issued || !hasWarning(s, prefixOf(warnStale)) || ready(s) {
		t.Fatalf("stale: %+v", s)
	}
	s = cliSummary(t, newWorld(t, worldOpts{dyn: []runtime.Object{boxeObj(t, v1alpha1.SandboxStatus{})}}))
	if s.Bound || !hasWarning(s, warnNotReported) {
		t.Fatalf("unreported: %+v", s)
	}
	// exec refuses a pod the status names that is no longer the Sandbox's.
	o := standard(t)
	bad := readyStatus(t)
	bad.PodUID = "other"
	o.dyn = append(o.dyn, boxeObj(t, bad))
	w = newWorld(t, o)
	if code, _, errOut := w.run("", "exec", testClaim, "--", "true"); code != ExitFailed || !strings.Contains(errOut, "no longer its pod") || len(w.exec.runs) != 0 {
		t.Fatalf("exec: exit %d %s", code, errOut)
	}
}

func TestSummaryOfAHealthySandbox(t *testing.T) {
	w := newWorld(t, standard(t))
	s := getSummary(t, w)
	if len(s.Warnings) != 0 {
		t.Fatalf("warnings %v", s.Warnings)
	}
	if !s.Bound || s.Pod != sbxName || s.Node != testNode || s.Sandbox != sbxName || s.Creator != "alice" || s.WarmPool != "coding" {
		t.Errorf("binding %+v", s)
	}
	if s.SPIFFEID != "spiffe://boxe.local/ns/research/sandbox/alice-coding" || !s.Certificate.Issued || s.Certificate.Serial != "ab12" {
		t.Errorf("identity %s %+v", s.SPIFFEID, s.Certificate)
	}
	if len(s.Labels) != 2 || s.Labels["boxe.dev/profile"] != "coding" || s.Labels["boxe.dev/sandbox"] != testClaim {
		t.Errorf("selection labels %v (only boxe.dev/ keys count, plus boxe.dev/sandbox from the binding)", s.Labels)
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
			if want := "spiffe://" + testTD + "/ns/" + testNS + "/sandbox/" + testClaim; s.SPIFFEID != want {
				t.Errorf("SPIFFE ID %s, want the expected %s", s.SPIFFEID, want)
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
	// And boxe.dev/sandbox is the claim's name, as the binding will make it.
	if s.Labels["boxe.dev/sandbox"] != testClaim {
		t.Fatalf("labels before binding %v, want boxe.dev/sandbox %s (the claim's name)", s.Labels, testClaim)
	}
}

func TestCreateFailsWhenAdmissionRefuses(t *testing.T) {
	w := newWorld(t, standard(t))
	msg := `sandboxes.boxe.boxeai.github.io "x" is forbidden: ValidatingAdmissionPolicy 'boxe-creator-boxe-sandbox' with binding 'boxe-creator-boxe-sandbox' denied request: the creator stamp must name the requester`
	w.dyn.PrependReactor("create", "sandboxes", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewInvalid(schema.GroupKind{Group: "boxe.boxeai.github.io", Kind: "Sandbox"}, "x",
			field.ErrorList{field.Forbidden(field.NewPath("metadata"), msg)})
	})
	code, _, errOut := w.run("", "create", "x", "--class", "coding")
	if code != ExitFailed || !strings.Contains(errOut, "admission refused the Sandbox:") || !strings.Contains(errOut, "boxe-creator-boxe-sandbox") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	w.dyn.PrependReactor("create", "sandboxes", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(BoxeSandboxGVR.GroupResource(), "x",
			errorString(`User "bob" cannot create resource "sandboxes"`))
	})
	code, _, errOut = w.run("", "create", "x", "--class", "coding")
	if code != ExitFailed || !strings.Contains(errOut, "not allowed to create Sandboxes (sandboxes.boxe.boxeai.github.io) in research") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	w.dyn.PrependReactor("create", "sandboxes", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewAlreadyExists(BoxeSandboxGVR.GroupResource(), "x")
	})
	code, _, errOut = w.run("", "create", "x", "--class", "coding")
	if code != ExitFailed || !strings.Contains(errOut, `a Sandbox named "x" already exists`) {
		t.Fatalf("exit %d: %s", code, errOut)
	}
}

type errorString string

func (e errorString) Error() string { return string(e) }

func TestCreateFailsWhenTheWaitTimesOut(t *testing.T) {
	// boxe-controller never reports.
	w := newWorld(t, worldOpts{dyn: []runtime.Object{classObj("coding", "coding")}})
	code, _, errOut := w.run("", "create", "x", "--class", "coding", "--timeout", "50ms")
	if code != ExitFailed || !strings.Contains(errOut, "timed out after 50ms waiting for boxe-controller to report on the Sandbox") ||
		!strings.Contains(errOut, "boxectl sandbox delete x -n research") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	// Bound, but no certificate recorded.
	w = newWorld(t, standard(t))
	st := readyStatus(t)
	st.Phase, st.Certificate = v1alpha1.SandboxPending, &v1alpha1.SandboxCertificate{Known: true}
	st.Warnings = []string{fmt.Sprintf(warnCertNotIssued, sbxName)}
	fakeController(w, &st, nil)
	code, out, errOut := w.run("", "create", testClaim, "--class", "coding", "--timeout", "50ms")
	if code != ExitFailed || !strings.Contains(errOut, "waiting for boxe-node to record the Sandbox Certificate") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if !strings.Contains(out, "boxe-node has not recorded a Sandbox Certificate") {
		t.Errorf("timeout did not print the summary with its warning:\n%s", out)
	}
}

// A Claimed condition False is final: create stops waiting and says why.
func TestCreateFailsWhenNoClaimIsMade(t *testing.T) {
	w := newWorld(t, standard(t))
	st := v1alpha1.SandboxStatus{Phase: v1alpha1.SandboxFailed, Conditions: []metav1.Condition{{Type: v1alpha1.ConditionClaimed,
		Status: metav1.ConditionFalse, Reason: v1alpha1.ReasonClaimNotOwned, Message: "a SandboxClaim named x exists", LastTransitionTime: metav1.NewTime(testNow)}}}
	fakeController(w, &st, nil)
	code, _, errOut := w.run("", "create", "x", "--class", "coding", "--timeout", "1m")
	if code != ExitFailed || !strings.Contains(errOut, "boxe-controller made no claim for Sandbox research/x (ClaimNotOwned)") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
}

func TestUsageErrorsNeverConnect(t *testing.T) {
	w := newWorld(t, standard(t))
	for _, args := range [][]string{
		{"create", "x"},
		{"create", "--class", "coding"},
		{"create", "Not_A_Name", "--class", "coding"},
		{"create", "x", "--class", "coding", "--timeout", "0s"},
		{"create", "x", "--class", "coding", "-o", "yaml"},
		{"get"},
		{"get", "a", "b"},
		{"get", "x", "-n", "Bad NS"},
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
	if code != ExitFailed || !strings.Contains(errOut, `no Sandbox "nosuch" in namespace research`) {
		t.Fatalf("exit %d: %s", code, errOut)
	}
}

// delete deletes the boxe Sandbox; a claim of that name is not touched.
func TestDeleteRemovesTheSandbox(t *testing.T) {
	o := standard(t)
	o.dyn = append(o.dyn, boxeObj(t, readyStatus(t)))
	w := newWorld(t, o)
	code, out, errOut := w.run("", "delete", testClaim)
	if code != ExitOK || !strings.Contains(out, "Sandbox research/alice-coding deleted") {
		t.Fatalf("exit %d: %s%s", code, out, errOut)
	}
	if _, err := w.dyn.Resource(BoxeSandboxGVR).Namespace(testNS).Get(context.Background(), testClaim, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("Sandbox still there: %v", err)
	}
	code, _, errOut = w.run("", "delete", testClaim)
	if code != ExitFailed || !strings.Contains(errOut, `no Sandbox "alice-coding"`) {
		t.Fatalf("second delete: exit %d: %s", code, errOut)
	}
	// Only a boxe Sandbox is a Sandbox: a claim of the name is not deleted.
	if _, err := w.dyn.Resource(claimGVR).Namespace(testNS).Get(context.Background(), testClaim, metav1.GetOptions{}); err != nil {
		t.Fatalf("delete touched the claim: %v", err)
	}
}

func TestExecRunsInTheBoundPod(t *testing.T) {
	o := standard(t)
	o.dyn = append(o.dyn, boxeObj(t, readyStatus(t)))
	w := newWorld(t, o)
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

func TestExecRefusesAnUnboundSandbox(t *testing.T) {
	o := standard(t)
	o.kube = nil
	o.dyn = append(o.dyn, boxeObj(t, v1alpha1.SandboxStatus{}))
	w := newWorld(t, o)
	code, _, errOut := w.run("", "shell", testClaim)
	if code != ExitFailed || !strings.Contains(errOut, "is not bound to a running Sandbox") || len(w.exec.runs) != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	// A claim of the name, with no boxe Sandbox, is no Sandbox.
	w = newWorld(t, standard(t))
	code, _, errOut = w.run("", "exec", testClaim, "--", "true")
	if code != ExitFailed || !strings.Contains(errOut, `no Sandbox "alice-coding"`) || len(w.exec.runs) != 0 {
		t.Fatalf("a claim alone: exit %d: %s", code, errOut)
	}
}

// classes lists the classes the user may use here (SelfSubjectAccessReview
// on verb use), each with the policies its labels and boxe.dev/class get.
func TestClassesListsUsableClassesAndTheirPolicies(t *testing.T) {
	o := standard(t)
	o.dyn = append(o.dyn, classObj("bare", "bare"), classObj("forbidden", "coding"))
	w := newWorld(t, o)
	var asked []string
	w.kube.PrependReactor("create", "selfsubjectaccessreviews", func(a clienttesting.Action) (bool, runtime.Object, error) {
		r := a.(clienttesting.CreateAction).GetObject().(*authorizationv1.SelfSubjectAccessReview)
		ra := r.Spec.ResourceAttributes
		asked = append(asked, ra.Verb+" "+ra.Resource+"/"+ra.Name+" in "+ra.Namespace)
		r.Status.Allowed = ra.Verb == "create" || (ra.Verb == "use" && ra.Resource == "sandboxclasses" && ra.Name != "forbidden")
		return true, r, nil
	})
	code, out, errOut := w.run("", "classes", "-o", "json")
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	var got Classes
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Classes) != 2 || got.Classes[0].Name != "bare" || got.Classes[1].Name != "coding" || got.CanCreate == nil || !*got.CanCreate {
		t.Fatalf("classes %+v (forbidden is not usable here); asked %v", got.Classes, asked)
	}
	if !slices.Contains(asked, "use sandboxclasses/forbidden in research") {
		t.Errorf("asked %v", asked)
	}
	bare, cod := got.Classes[0], got.Classes[1]
	if len(bare.EgressPolicies) != 0 || !slices.Contains(bare.Warnings, warnNoEgress) || slices.Contains(bare.Warnings, warnNoIngress) || bare.RunAsUser != 1000 || bare.RunAsGroup != 1000 {
		t.Errorf("bare %+v", bare)
	}
	if len(cod.EgressPolicies) != 1 || cod.EgressPolicies[0].Name != "coding" || len(cod.IngressPolicies) != 1 || len(cod.Warnings) != 0 ||
		cod.Labels["boxe.dev/class"] != "coding" || cod.Level != "NonRoot" || cod.MaxMemory != "1Gi" || cod.MaxCPU != "1" {
		t.Errorf("coding %+v", cod)
	}
	code, out, _ = w.run("", "classes")
	if code != ExitOK || !strings.Contains(out, "Class:     bare (NonRoot, RuntimeClass kata-qemu)") ||
		!strings.Contains(out, "python:3.13-alpine (also allowed: ghcr.io/acme/)") {
		t.Fatalf("text:\n%s", out)
	}
}

// list lists the boxe Sandboxes; a claim of no boxe Sandbox is not one.
func TestList(t *testing.T) {
	o := standard(t)
	pending := boxeObj(t, v1alpha1.SandboxStatus{})
	pending.SetName("pending")
	o.dyn = append(o.dyn, boxeObj(t, readyStatus(t)), pending, claimObj("stray", "uid-stray", "coding"))
	w := newWorld(t, o)
	code, out, errOut := w.run("", "list")
	if code != ExitOK {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[1], "alice-coding") || !strings.Contains(lines[1], "issued") ||
		!strings.HasPrefix(lines[2], "pending") || !strings.Contains(lines[2], "NotReported") || strings.Contains(out, "stray") {
		t.Fatalf("list:\n%s", out)
	}
}

// The hostnames are the Ingress Gateway's own.
func TestIngressDefaults(t *testing.T) {
	h := ingress.Host{Port: 8080, Name: "alice-coding", Namespace: "research"}
	if got := hostname(8080, "alice-coding", "research", "x.example"); got != h.String("x.example") {
		t.Fatalf("hostname %q, gateway's %q", got, h.String("x.example"))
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

// An EgressPolicy holding a field this build does not know (here
// matchLabels misspelled, which the API server keeps) is shown
// Invalid, computed, even under a True status: the Egress Gateway rejects
// it. Decoded from the fields this build knows, its selector is empty, so
// it is listed for this Sandbox, as the gateway selects it.
func TestEgressPolicyWithUnknownFieldShownInvalid(t *testing.T) {
	w := newWorld(t, standard(t))
	p := egressPol("typo", map[string]string{"boxe.dev/profile": "other"}, acceptedCond(metav1.ConditionTrue, "Accepted", "", 1))
	u := toU(t, p, v1alpha1.GroupVersion.String(), "EgressPolicy")
	u.Object["spec"].(map[string]any)["sandboxSelector"] = map[string]any{"matchLabel": map[string]any{"boxe.dev/profile": "other"}}
	if _, err := w.dyn.Resource(egressGVR).Namespace(testNS).Create(context.Background(), u, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	s := getSummary(t, w)
	var got *PolicyStatus
	for i := range s.EgressPolicies {
		if s.EgressPolicies[i].Name == "typo" {
			got = &s.EgressPolicies[i]
		}
	}
	if got == nil || got.Accepted != "False" || got.Reason != v1alpha1.ReasonInvalid || got.Source != "computed" || !strings.Contains(got.Message, "matchLabel") {
		t.Fatalf("typo: %+v (all %+v)", got, s.EgressPolicies)
	}
	if !hasWarning(s, "EgressPolicy typo is not Accepted (Invalid:") {
		t.Errorf("warnings %v", s.Warnings)
	}
}
