package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/samueltorres/boxe/internal/certminter"
	"github.com/samueltorres/boxe/internal/ingress"
	"github.com/samueltorres/boxe/internal/localca"
)

type fixedPool struct{ p *localca.Pool }

func (f fixedPool) Current() *localca.Pool { return f.p }

func servingPool(t *testing.T, constrainTo string) *localca.Pool {
	t.Helper()
	var ca *localca.CA
	var err error
	if constrainTo == "" {
		ca, err = localca.GenerateCA("ingress-serving-test", localca.KeyTypeECDSAP256, 24*time.Hour)
	} else {
		ca, err = localca.GenerateConstrainedCA("ingress-serving-test", localca.KeyTypeECDSAP256, 24*time.Hour, constrainTo)
	}
	if err != nil {
		t.Fatal(err)
	}
	return &localca.Pool{CAs: []*localca.CA{ca}, ActiveForSigning: ca.ID}
}

func TestServingMinterRefusesUnconstrainedCA(t *testing.T) {
	m := newServingMinter(fixedPool{servingPool(t, "")}, ingress.DefaultDomain, defaultLimits, nil)
	if _, err := m.Mint("8080-a.research.sandboxes.internal"); !errors.Is(err, certminter.ErrCAUnconstrained) {
		t.Fatalf("unconstrained CA: %v", err)
	}
	if err := checkConstrained(servingPool(t, ""), ingress.DefaultDomain); err == nil {
		t.Fatal("readiness accepts an unconstrained CA")
	}
	if err := checkConstrained(servingPool(t, "other.internal"), ingress.DefaultDomain); err == nil {
		t.Fatal("readiness accepts a CA constrained to another domain")
	}
	lim := defaultLimits
	lim.AllowUnconstrainedCA = true
	if _, err := newServingMinter(fixedPool{servingPool(t, "")}, ingress.DefaultDomain, lim, nil).Mint("8080-a.research.sandboxes.internal"); err != nil {
		t.Fatalf("--allow-unconstrained-ca: %v", err)
	}
	// Names outside the scheme are refused by syntax, as before.
	m = newServingMinter(fixedPool{servingPool(t, ingress.DefaultDomain)}, ingress.DefaultDomain, defaultLimits, nil)
	for _, n := range []string{"example.com", "sandboxes.internal", "8080-a.b.c.research.sandboxes.internal"} {
		if _, err := m.Mint(n); !errors.Is(err, certminter.ErrNameRefused) {
			t.Errorf("%s: %v", n, err)
		}
	}
}

// A flood of junk hostnames, every one of the scheme (what a Guest with a
// wildcard egress rule over the ingress domain can send), over real TLS
// with the production limits: handshakes for a hostname in use never fail
// or stall, its renewal during the flood is not rate limited, the flood
// mints no more than the bucket allows, and a new real hostname succeeds
// as soon as the flood stops.
func TestJunkSNIFloodDoesNotStopRealHostname(t *testing.T) {
	const real = "8080-alice-1.research.sandboxes.internal"
	pool := servingPool(t, ingress.DefaultDomain)
	var offset atomic.Int64 // the minter's clock, ahead of the wall clock
	clock := func() time.Time { return time.Now().Add(time.Duration(offset.Load())) }
	metrics := certminter.NewMetrics(prometheus.NewRegistry(), "boxe_ingress_certs")
	m := newServingMinter(fixedPool{pool}, ingress.DefaultDomain, defaultLimits, metrics)
	m.Now = clock

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srvCfg := &tls.Config{SessionTicketsDisabled: true, Time: clock, GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		l, err := m.Mint(h.ServerName)
		if err != nil {
			return nil, err
		}
		c, err := tls.X509KeyPair(l.ChainPEM, l.KeyPEM)
		return &c, err
	}}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				tc := tls.Server(c, srvCfg)
				_ = tc.SetDeadline(time.Now().Add(10 * time.Second))
				_ = tc.Handshake()
			}()
		}
	}()
	roots := x509.NewCertPool()
	roots.AddCert(pool.TrustAnchors()[0])
	handshake := func(name string, verify bool) (time.Duration, error) {
		start := time.Now()
		c, err := net.DialTimeout("tcp", ln.Addr().String(), 5*time.Second)
		if err != nil {
			return 0, err
		}
		defer c.Close()
		tc := tls.Client(c, &tls.Config{ServerName: name, RootCAs: roots, InsecureSkipVerify: !verify, Time: clock})
		_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
		err = tc.Handshake()
		return time.Since(start), err
	}

	if _, err := handshake(real, true); err != nil {
		t.Fatalf("before the flood: %v", err)
	}
	mintsBefore := testutil.ToFloat64(metrics.Mints)

	stop := make(chan struct{})
	var flood sync.WaitGroup
	var junkOK, junkFailed atomic.Int64
	var seq atomic.Int64
	floodStart := time.Now()
	for range 32 {
		flood.Add(1)
		go func() {
			defer flood.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				n := seq.Add(1)
				if _, err := handshake(fmt.Sprintf("%d-junk%d.ns%d.sandboxes.internal", 1+n%65535, n, n%97), false); err != nil {
					junkFailed.Add(1)
				} else {
					junkOK.Add(1)
				}
			}
		}()
	}

	var lat []time.Duration
	probe := func(phase string, d time.Duration) {
		for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			took, err := handshake(real, true)
			if err != nil {
				t.Fatalf("%s: handshake for %s failed during the flood: %v", phase, real, err)
			}
			lat = append(lat, took)
		}
	}
	probe("flood", time.Second)
	// Ten minutes on: the real hostname's leaf needs renewing, while the
	// flood keeps the new-name bucket empty. A renewal takes no token.
	offset.Store(int64(10 * time.Minute))
	time.Sleep(100 * time.Millisecond) // let the flood drain the refilled bucket
	rateLimitedBefore := testutil.ToFloat64(metrics.Refusals.WithLabelValues(certminter.RefusedRateLimited))
	probe("renewal", time.Second)
	if testutil.ToFloat64(metrics.Refusals.WithLabelValues(certminter.RefusedRateLimited)) == rateLimitedBefore {
		t.Fatal("the flood was not being rate limited during the renewal")
	}
	close(stop)
	flood.Wait()
	floodFor := time.Since(floodStart)

	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	p99 := lat[len(lat)*99/100]
	t.Logf("flood: %d junk handshakes in %s (%d got a leaf, %d refused); %d real handshakes, p50 %s, p99 %s; live leaves %d",
		junkOK.Load()+junkFailed.Load(), floodFor.Round(time.Millisecond), junkOK.Load(), junkFailed.Load(), len(lat),
		lat[len(lat)/2], p99, m.Live())
	if p99 > time.Second {
		t.Fatalf("real hostname handshakes stalled: p99 %s", p99)
	}
	if junkFailed.Load() == 0 {
		t.Fatal("no junk name was refused")
	}
	// Two bursts (start, and after the clock jump) and the sustained rate.
	allowed := float64(2*defaultLimits.NewNameBurst) + defaultLimits.NewNameRate*floodFor.Seconds() + 2
	if minted := testutil.ToFloat64(metrics.Mints) - mintsBefore; minted > allowed+1 { // +1: the renewal
		t.Fatalf("the flood minted %v leaves, the bucket allows %v", minted, allowed)
	}
	if m.Live() > defaultLimits.MaxLeaves {
		t.Fatalf("live %d past the cap", m.Live())
	}

	// A hostname first seen after the flood: one token is back within
	// 1/rate seconds.
	time.Sleep(time.Duration(float64(time.Second)/defaultLimits.NewNameRate) + 50*time.Millisecond)
	if _, err := handshake("8080-bob-1.research.sandboxes.internal", true); err != nil {
		t.Fatalf("a new hostname after the flood: %v", err)
	}
}
