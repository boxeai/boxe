package sandboxcli

import (
	"strings"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	clienttesting "k8s.io/client-go/testing"
)

var otherInstall = map[string]string{"trustDomain": "example.org", "sandboxRuntimeClasses": "kata-qemu"}

// The SPIFFE ID comes from the published settings, not from defaults.
func TestSummaryUsesPublishedSettings(t *testing.T) {
	o := standard(t)
	o.kube = nil // not bound: the expected SPIFFE ID, from the settings
	o.settings = otherInstall
	s := getSummary(t, newWorld(t, o))
	if s.SPIFFEID != "spiffe://example.org/ns/research/sandbox/alice-coding" {
		t.Errorf("SPIFFE ID %s, want the published trust domain's", s.SPIFFEID)
	}
	for _, w := range s.Warnings {
		if strings.Contains(w, "install settings") {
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
			if s.SPIFFEID != "spiffe://<trust-domain>/ns/research/sandbox/alice-coding" {
				t.Fatalf("%s", s.SPIFFEID)
			}
			if !hasWarning(s, "cannot read the install settings (ConfigMap boxe-system/boxe-install)") {
				t.Fatalf("warnings %v", s.Warnings)
			}
		})
	}
}
