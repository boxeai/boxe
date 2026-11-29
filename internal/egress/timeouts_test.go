package egress

import (
	"testing"
	"time"

	extprocfilterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
)

// TestListenerTimeouts holds mitm_listener.yaml's inner ext_proc timeouts to
// InnerExtprocTimeout, and the credential deadline below them (D53).
func TestListenerTimeouts(t *testing.T) {
	l, err := BuildListener(nil)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, fc := range l.GetFilterChains() {
		for _, f := range fc.GetFilters() {
			hcm := &hcmv3.HttpConnectionManager{}
			if f.GetTypedConfig().UnmarshalTo(hcm) != nil {
				continue
			}
			for _, hf := range hcm.GetHttpFilters() {
				ep := &extprocfilterv3.ExternalProcessor{}
				if hf.GetTypedConfig().UnmarshalTo(ep) != nil {
					continue
				}
				n++
				if got := ep.GetMessageTimeout().AsDuration(); got != InnerExtprocTimeout {
					t.Errorf("%s: message_timeout %s, want %s", fc.GetName(), got, InnerExtprocTimeout)
				}
				if got := ep.GetGrpcService().GetTimeout().AsDuration(); got != InnerExtprocTimeout {
					t.Errorf("%s: grpc timeout %s, want %s", fc.GetName(), got, InnerExtprocTimeout)
				}
			}
		}
	}
	if n != 2 {
		t.Fatalf("found %d inner ext_proc filters, want 2", n)
	}
	if err := CheckCredentialTimeout(CredentialTimeout); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []time.Duration{0, -time.Second, InnerExtprocTimeout, InnerExtprocTimeout - CredentialMargin + time.Millisecond} {
		if CheckCredentialTimeout(bad) == nil {
			t.Errorf("credential timeout %s accepted", bad)
		}
	}
	if CheckCredentialTimeout(InnerExtprocTimeout-CredentialMargin) != nil {
		t.Error("the largest allowed timeout refused")
	}
}
