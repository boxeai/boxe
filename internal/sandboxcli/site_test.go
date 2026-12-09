package sandboxcli

import (
	"bytes"
	"strings"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	clienttesting "k8s.io/client-go/testing"

	"github.com/boxeai/boxe/api/v1alpha1"
)

var otherInstall = map[string]string{"trustDomain": "example.org", "ingressDomain": "sb.example.org", "ingressAudience": "boxe-ingress", "sandboxRuntimeClasses": "kata-qemu"}

// The SPIFFE ID and the hostnames come from the published settings, not
// from defaults.
func TestSummaryUsesPublishedSettings(t *testing.T) {
	o := standard(t)
	o.kube = nil // not bound: the expected SPIFFE ID, from the settings
	o.settings = otherInstall
	s := getSummary(t, newWorld(t, o))
	if s.SPIFFEID != "spiffe://example.org/ns/research/sandbox/alice-coding" {
		t.Errorf("SPIFFE ID %s, want the published trust domain's", s.SPIFFEID)
	}
	if len(s.Hostnames) != 1 || s.Hostnames[0].Host != "8080-alice-coding.research.sb.example.org" {
		t.Errorf("hostnames %+v", s.Hostnames)
	}
	for _, w := range s.Warnings {
		if strings.Contains(w, "install settings") || strings.Contains(w, "ingress domain") {
			t.Errorf("warning %q with readable settings", w)
		}
	}
	if strings.Contains(s.SPIFFEID, unknownTrustDomain) {
		t.Error("placeholder with known settings")
	}
}

// With the trust domain known, a certificate record under another trust
// domain is a mismatch, not this Sandbox's identity.
func TestRecordUnderAnotherTrustDomain(t *testing.T) {
	o := standard(t)
	o.settings = otherInstall // the record names boxe.local
	s := getSummary(t, newWorld(t, o))
	if s.Certificate.Issued || !hasWarning(s, "the certificate record names spiffe://boxe.local/") {
		t.Fatalf("%+v %v", s.Certificate, s.Warnings)
	}
	if s.SPIFFEID != "spiffe://example.org/ns/research/sandbox/alice-coding" {
		t.Errorf("SPIFFE ID %s", s.SPIFFEID)
	}
}

// Unreadable settings: nothing is guessed. Placeholders, and warnings that
// say why.
func TestSettingsUnreadable(t *testing.T) {
	for name, o := range map[string]worldOpts{"missing": {noSettings: true}, "forbidden": {}} {
		t.Run(name, func(t *testing.T) {
			std := standard(t)
			std.kube, std.noSettings = nil, o.noSettings
			w := newWorld(t, std)
			if name == "forbidden" {
				w.kube.PrependReactor("get", "configmaps", func(clienttesting.Action) (bool, runtime.Object, error) {
					return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "configmaps"}, "boxe-install", nil)
				})
			}
			s := getSummary(t, w)
			if s.SPIFFEID != "spiffe://<trust-domain>/ns/research/sandbox/alice-coding" ||
				len(s.Hostnames) != 1 || s.Hostnames[0].Host != "8080-alice-coding.research.<ingress-domain>" {
				t.Fatalf("%s %+v", s.SPIFFEID, s.Hostnames)
			}
			if !hasWarning(s, "cannot read the install settings (ConfigMap boxe-system/boxe-install)") || !hasWarning(s, "the ingress domain is unknown: hostnames show <ingress-domain>") {
				t.Fatalf("warnings %v", s.Warnings)
			}
		})
	}
}

// IngressPolicy status: the written condition for the current
// generation is shown as is; "computed" only while there is none.
func TestIngressPolicyStatusShown(t *testing.T) {
	cond := func(status metav1.ConditionStatus, reason, msg string, gen int64) []metav1.Condition {
		return []metav1.Condition{{Type: v1alpha1.ConditionAccepted, Status: status, Reason: reason, Message: msg, ObservedGeneration: gen,
			LastTransitionTime: metav1.NewTime(testNow)}}
	}
	broken := func(p *v1alpha1.IngressPolicy) { p.Spec.Rules[0].From = nil }
	for _, tc := range []struct {
		name           string
		conds          []metav1.Condition
		obsGen         int64
		mutate         func(*v1alpha1.IngressPolicy)
		accepted, src  string
		reason, inText string
	}{
		{"no status", nil, 0, nil, "True", "computed", "Accepted", "True (computed)"},
		{"written True", cond("True", "Accepted", "valid", 1), 1, nil, "True", "status", "Accepted", "True  "},
		{"written False", cond("False", "Invalid", "invalid: from the gateway", 1), 1, nil, "False", "status", "Invalid", "invalid: from the gateway"},
		{"older generation", cond("False", "Invalid", "old", 0), 0, nil, "True", "computed", "Accepted", "True (computed)"},
		{"written True, refused here", cond("True", "Accepted", "valid", 1), 1, broken, "False", "computed", "Invalid", "False (computed)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := standard(t)
			p := ingressPol("coding-agent", coding(), 8080)
			p.Status.Conditions, p.Status.ObservedGeneration = tc.conds, tc.obsGen
			if tc.mutate != nil {
				tc.mutate(p)
			}
			o.dyn[len(o.dyn)-1] = toU(t, p, v1alpha1.GroupVersion.String(), "IngressPolicy")
			w := newWorld(t, o)
			s := getSummary(t, w)
			if len(s.IngressPolicies) != 1 {
				t.Fatalf("ingress %+v", s.IngressPolicies)
			}
			ps := s.IngressPolicies[0]
			if ps.Accepted != tc.accepted || ps.Source != tc.src || ps.Reason != tc.reason {
				t.Errorf("%+v, want %s %s %s", ps, tc.accepted, tc.src, tc.reason)
			}
			var b bytes.Buffer
			writeSummary(&b, s)
			out := b.String()
			if !strings.Contains(out, tc.inText) {
				t.Errorf("text lacks %q:\n%s", tc.inText, out)
			}
			if tc.src == "status" && strings.Contains(out, "(computed)") {
				t.Errorf("a written condition shown as computed:\n%s", out)
			}
		})
	}
}
