package certminter

import (
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/boxeai/boxe/internal/localca"
)

type fixedCA struct{ p *localca.CA }

func (f fixedCA) Current() *localca.CA { return f.p }

// verifyChain verifies a served chain (leaf first) against roots, with the
// served intermediates.
func verifyChain(chain [][]byte, roots *x509.CertPool, dns string, now time.Time) error {
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return err
	}
	inter := x509.NewCertPool()
	for _, d := range chain[1:] {
		c, err := x509.ParseCertificate(d)
		if err != nil {
			return err
		}
		inter.AddCert(c)
	}
	_, err = leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, DNSName: dns, CurrentTime: now})
	return err
}

func newCA(t *testing.T) *localca.CA {
	t.Helper()
	ca, err := localca.GenerateCA("egress-mitm-test", localca.KeyTypeECDSAP256, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func TestMint(t *testing.T) {
	pool := newCA(t)
	now := time.Now()
	m := &Minter{CA: fixedCA{pool}, Now: func() time.Time { return now }}
	l, err := m.Mint("api.example.com")
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(l.ChainPEM, l.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(pair.Certificate[0])
	if got := leaf.NotAfter.Sub(leaf.NotBefore); got != LeafLifetime {
		t.Fatalf("lifetime %s", got)
	}
	if leaf.IsCA || len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "api.example.com" || len(leaf.IPAddresses) != 0 {
		t.Fatalf("leaf %+v", leaf)
	}
	if len(pair.Certificate) != 2 {
		t.Fatalf("served chain is %d certificates, want the leaf and the intermediate", len(pair.Certificate))
	}
	if err := verifyChain(pair.Certificate, pool.Roots(), "api.example.com", now); err != nil {
		t.Fatal(err)
	}
	// Reused while fresh, re-minted past a third of its life.
	again, _ := m.Mint("api.example.com")
	if again.Serial != l.Serial {
		t.Fatal("not cached")
	}
	now = now.Add(6 * time.Minute)
	fresh, _ := m.Mint("api.example.com")
	if fresh.Serial == l.Serial {
		t.Fatal("stale leaf reused")
	}
}

func TestMintRefuses(t *testing.T) {
	m := &Minter{CA: fixedCA{newCA(t)}}
	for _, name := range []string{"", "1.2.3.4", "*.example.com", "example.com.", "a..b", "-a.com", "1.2.3", "a b.com", "::1"} {
		if _, err := m.Mint(name); !errors.Is(err, ErrNameRefused) {
			t.Errorf("%q: %v", name, err)
		}
	}
	if _, err := (&Minter{CA: fixedCA{nil}}).Mint("ok.example.com"); err == nil {
		t.Error("minted without a CA")
	}
}

func TestMintAllow(t *testing.T) {
	m := &Minter{CA: fixedCA{newCA(t)}, Allow: func(n string) bool { return n == "ok.example.com" }}
	if _, err := m.Mint("ok.example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Mint("other.example.com"); !errors.Is(err, ErrNameRefused) {
		t.Fatalf("not refused: %v", err)
	}
}

func newConstrainedCA(t *testing.T, domain string) *localca.CA {
	t.Helper()
	ca, err := localca.GenerateConstrainedCA("ingress-serving-test", localca.KeyTypeECDSAP256, 24*time.Hour, domain)
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func TestMintCapRefusesNewNamesNotRenewals(t *testing.T) {
	now := time.Now()
	reg := prometheus.NewRegistry()
	m := &Minter{CA: fixedCA{newCA(t)}, Now: func() time.Time { return now }, MaxLeaves: 3, Metrics: NewMetrics(reg, "t")}
	first := map[string]string{}
	for _, n := range []string{"a.example.com", "b.example.com", "c.example.com"} {
		l, err := m.Mint(n)
		if err != nil {
			t.Fatal(err)
		}
		first[n] = l.Serial
	}
	if _, err := m.Mint("d.example.com"); !errors.Is(err, ErrCapReached) {
		t.Fatalf("past the cap: %v", err)
	}
	// A hit and a renewal at the cap are not refused: neither adds a leaf.
	if l, err := m.Mint("a.example.com"); err != nil || l.Serial != first["a.example.com"] {
		t.Fatalf("hit: %v", err)
	}
	now = now.Add(6 * time.Minute)
	if l, err := m.Mint("a.example.com"); err != nil || l.Serial == first["a.example.com"] {
		t.Fatalf("renewal at the cap: %v", err)
	}
	if m.Live() != 3 {
		t.Fatalf("live %d", m.Live())
	}
	// b and c expire (minted at t0); a was renewed at t0+6m.
	now = now.Add(10 * time.Minute)
	if m.Live() != 1 {
		t.Fatalf("live %d after b and c expired", m.Live())
	}
	if _, err := m.Mint("d.example.com"); err != nil {
		t.Fatalf("after expiry: %v", err)
	}
	if got := testutil.ToFloat64(m.Metrics.Refusals.WithLabelValues(RefusedCapReached)); got != 1 {
		t.Fatalf("cap refusals %v", got)
	}
	if got := testutil.ToFloat64(m.Metrics.Mints); got != 5 {
		t.Fatalf("mints %v", got)
	}
	if got := testutil.ToFloat64(m.Metrics.Hits); got != 1 {
		t.Fatalf("hits %v", got)
	}
	if got := testutil.ToFloat64(m.Metrics.Live); got != 2 {
		t.Fatalf("live gauge %v", got)
	}
}

func TestMintRateLimitsNewNames(t *testing.T) {
	now := time.Now()
	m := &Minter{CA: fixedCA{newCA(t)}, Now: func() time.Time { return now }, NewNameRate: 2, NewNameBurst: 3,
		Metrics: NewMetrics(prometheus.NewRegistry(), "t")}
	for i := range 3 {
		if _, err := m.Mint(fmt.Sprintf("n%d.example.com", i)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.Mint("n3.example.com"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("past the burst: %v", err)
	}
	// Hits and renewals take no token.
	for range 10 {
		if _, err := m.Mint("n0.example.com"); err != nil {
			t.Fatal(err)
		}
	}
	now = now.Add(500 * time.Millisecond)
	if _, err := m.Mint("n3.example.com"); err != nil {
		t.Fatalf("one token after 500ms at 2/s: %v", err)
	}
	if _, err := m.Mint("n4.example.com"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("second name in 500ms: %v", err)
	}
	now = now.Add(6 * time.Minute)
	m.NewNameRate = 1e-9 // no refill: renewals must still pass
	for i := range 4 {
		if _, err := m.Mint(fmt.Sprintf("n%d.example.com", i)); err != nil {
			t.Fatalf("renewal %d: %v", i, err)
		}
	}
	if got := testutil.ToFloat64(m.Metrics.Refusals.WithLabelValues(RefusedRateLimited)); got != 2 {
		t.Fatalf("rate refusals %v", got)
	}
}

// Mints of different names run in parallel: all of them must be inside the
// signing step at once, which a lock around key generation or signing
// would make impossible.
func TestMintsRunInParallel(t *testing.T) {
	const n = 8
	var arrived sync.WaitGroup
	arrived.Add(n)
	all := make(chan struct{})
	go func() { arrived.Wait(); close(all) }()
	m := &Minter{CA: fixedCA{newCA(t)}}
	m.beforeSign = func(string) {
		arrived.Done()
		select {
		case <-all:
		case <-time.After(5 * time.Second):
		}
	}
	errs := make(chan error, n)
	for i := range n {
		go func() {
			_, err := m.Mint(fmt.Sprintf("p%d.example.com", i))
			errs <- err
		}()
	}
	select {
	case <-all:
	case <-time.After(5 * time.Second):
		t.Fatal("mints were serialised: not all reached signing together")
	}
	for range n {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
}

// A slow mint for one name holds up neither another name nor the cache;
// a second request for the slow name joins the mint in flight.
func TestSlowMintDoesNotBlockOthers(t *testing.T) {
	release := make(chan struct{})
	var slowSigns atomic.Int32
	m := &Minter{CA: fixedCA{newCA(t)}, Metrics: NewMetrics(prometheus.NewRegistry(), "t")}
	if _, err := m.Mint("cached.example.com"); err != nil {
		t.Fatal(err)
	}
	m.beforeSign = func(name string) {
		if name == "slow.example.com" {
			slowSigns.Add(1)
			<-release
		}
	}
	slow := make(chan *Leaf, 2)
	for range 2 {
		go func() {
			l, err := m.Mint("slow.example.com")
			if err != nil {
				t.Error(err)
			}
			slow <- l
		}()
	}
	for slowSigns.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	done := make(chan error, 2)
	go func() { _, err := m.Mint("fast.example.com"); done <- err }()
	go func() { _, err := m.Mint("cached.example.com"); done <- err }()
	for range 2 {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("blocked behind a slow mint of another name")
		}
	}
	close(release)
	a, b := <-slow, <-slow
	if a == nil || b == nil || a.Serial != b.Serial || slowSigns.Load() != 1 {
		t.Fatalf("concurrent requests for one name signed %d leaves", slowSigns.Load())
	}
}

func TestServingKeySharedAndRotated(t *testing.T) {
	now := time.Now()
	m := &Minter{CA: fixedCA{newCA(t)}, Now: func() time.Time { return now }, KeyLifetime: 30 * time.Minute}
	a, _ := m.Mint("a.example.com")
	b, _ := m.Mint("b.example.com")
	if string(a.KeyPEM) != string(b.KeyPEM) {
		t.Fatal("leaves within the key lifetime do not share the serving key")
	}
	now = now.Add(31 * time.Minute)
	c, _ := m.Mint("c.example.com")
	if string(c.KeyPEM) == string(a.KeyPEM) {
		t.Fatal("serving key not rotated")
	}
	if _, err := tls.X509KeyPair(c.ChainPEM, c.KeyPEM); err != nil {
		t.Fatal(err)
	}
}

func TestRequireNameConstraint(t *testing.T) {
	const domain = "sandboxes.internal"
	m := &Minter{CA: fixedCA{newCA(t)}, RequireNameConstraint: domain, Metrics: NewMetrics(prometheus.NewRegistry(), "t")}
	if _, err := m.Mint("8080-a.ns.sandboxes.internal"); !errors.Is(err, ErrCAUnconstrained) {
		t.Fatalf("unconstrained CA: %v", err)
	}
	if got := testutil.ToFloat64(m.Metrics.Refusals.WithLabelValues(RefusedCAUnconstrained)); got != 1 {
		t.Fatalf("refusals %v", got)
	}
	if _, err := (&Minter{CA: fixedCA{newConstrainedCA(t, "other.internal")}, RequireNameConstraint: domain}).Mint("8080-a.ns.sandboxes.internal"); !errors.Is(err, ErrCAUnconstrained) {
		t.Fatalf("CA constrained to another domain: %v", err)
	}
	pool := newConstrainedCA(t, domain)
	m = &Minter{CA: fixedCA{pool}, RequireNameConstraint: domain}
	l, err := m.Mint("8080-a.ns.sandboxes.internal")
	if err != nil {
		t.Fatal(err)
	}
	roots := pool.Roots()
	pair, _ := tls.X509KeyPair(l.ChainPEM, l.KeyPEM)
	if err := verifyChain(pair.Certificate, roots, "8080-a.ns.sandboxes.internal", time.Now()); err != nil {
		t.Fatal(err)
	}
	// The constraint itself: a leaf the CA signs outside the domain, or
	// for an IP, does not verify, even if something mints it.
	for _, tmpl := range []*x509.Certificate{
		{DNSNames: []string{"api.example.com"}},
		{DNSNames: []string{"x.sandboxes.internal.evil.com"}},
		{IPAddresses: []net.IP{net.ParseIP("10.0.0.1")}},
		{IPAddresses: []net.IP{net.ParseIP("::1")}},
	} {
		tmpl.SerialNumber = big.NewInt(1)
		tmpl.NotBefore, tmpl.NotAfter = time.Now().Add(-time.Minute), time.Now().Add(time.Hour)
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		chain, err := pool.CreateCertificate(tmpl, pair.PrivateKey.(crypto.Signer).Public())
		if err != nil {
			t.Fatal(err)
		}
		if err := verifyChain(chain, roots, "", time.Now()); err == nil {
			t.Errorf("a leaf for %v %v verified under the constrained root", tmpl.DNSNames, tmpl.IPAddresses)
		}
	}
}

// The ingress serving CA's constraints must be on the root and on the
// intermediate: a constrained root above an unconstrained intermediate is
// refused.
func TestRequireNameConstraintOnBoth(t *testing.T) {
	const domain = "sandboxes.internal"
	r, err := localca.NewRoot("ingress-serving-test", localca.KeyTypeECDSAP256, 48*time.Hour, domain)
	if err != nil {
		t.Fatal(err)
	}
	bare := &localca.Root{Certificate: r.Certificate, Key: r.Key}
	ca, err := bare.NewIntermediate("ingress-serving-test", localca.KeyTypeECDSAP256, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&Minter{CA: fixedCA{ca}, RequireNameConstraint: domain}).Mint("8080-a.ns.sandboxes.internal"); !errors.Is(err, ErrCAUnconstrained) {
		t.Fatalf("unconstrained intermediate: %v", err)
	}
}

// A leaf never outlives the intermediate that signs it.
func TestLeafCappedAtIntermediate(t *testing.T) {
	r, err := localca.NewRoot("egress-mitm-test", localca.KeyTypeECDSAP256, 48*time.Hour, "")
	if err != nil {
		t.Fatal(err)
	}
	ca, err := r.NewIntermediate("egress-mitm-test", localca.KeyTypeECDSAP256, 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	l, err := (&Minter{CA: fixedCA{ca}}).Mint("api.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if !l.NotAfter.Equal(ca.Certificate.NotAfter) {
		t.Fatalf("leaf ends %s, intermediate %s", l.NotAfter, ca.Certificate.NotAfter)
	}
	expired := func() time.Time { return ca.Certificate.NotAfter.Add(time.Second) }
	if _, err := (&Minter{CA: fixedCA{ca}, Now: expired}).Mint("other.example.com"); err == nil {
		t.Fatal("minted from an expired intermediate")
	}
}
