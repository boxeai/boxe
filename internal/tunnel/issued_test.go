package tunnel

import (
	"sync"
	"testing"
	"time"
)

// OnIssued reports every installed certificate, first issue and renewal,
// naming the pod and the certificate's SPIFFE ID, serial and expiry.
func TestOnIssuedReportsEachInstalledCertificate(t *testing.T) {
	var mu sync.Mutex
	var got []Issued
	h := newHarness(t, func(h *harness) {
		h.cfg.OnIssued = func(i Issued) {
			mu.Lock()
			got = append(got, i)
			mu.Unlock()
		}
	})
	h.issuer.Lifetime = 3 * time.Second
	reg := h.sandbox("a", "uid-a", "vetha")
	reg.Binding.NodeName = "node-1"
	h.tun.Add(reg)
	first := h.waitCert(reg)
	eventually(t, "two reports (issue and renewal)", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(got) >= 2
	})
	mu.Lock()
	defer mu.Unlock()
	i := got[0]
	if i.Namespace != "team" || i.PodName != "a" || i.PodUID != "uid-a" || i.NodeName != "node-1" ||
		i.SPIFFEID != reg.Binding.SPIFFEID || i.Serial != first.serial || !i.NotAfter.Equal(first.notAfter) {
		t.Fatalf("first report %+v, want the installed certificate %s %s", i, first.serial, first.notAfter)
	}
	if got[1].Serial == i.Serial {
		t.Fatalf("renewal reported the same serial %s", i.Serial)
	}
}
