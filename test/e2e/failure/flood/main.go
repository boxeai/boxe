// Command flood is the ingress flood check of the failure-mode e2e
// (test/e2e/failure_test.go): a flood of junk server names sent straight at
// one boxe-ingress replica's listener, while a hostname in use and a cold
// hostname are tried.
//
//	flood serve              sleep, for kubectl exec
//	flood d67 [flags]        the check; one JSON summary on stdout
//
// A "handshake" here is a TLS handshake verified against the ingress
// serving CA for the exact hostname, followed by one HTTP/1.1 request, so a
// success means the replica held a leaf for that name and served it. The
// answer's status does not matter (the request carries no Caller
// credential).
package main

import (
	"bufio"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: flood serve|d67")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "serve":
		for {
			time.Sleep(time.Hour)
		}
	case "d67":
		d67(os.Args[2:])
	default:
		os.Exit(2)
	}
}

type attempt struct {
	At     float64 `json:"at"` // seconds since the flood started
	OK     bool    `json:"ok"`
	Status int     `json:"status,omitempty"`
	Err    string  `json:"err,omitempty"`
	// Serial is the leaf's serial number, hex, when the handshake
	// completed: it tells a new certificate from a reused one.
	Serial string `json:"serial,omitempty"`
}

type summary struct {
	Workers        int       `json:"workers"`
	FloodSeconds   float64   `json:"flood_seconds"`
	JunkHandshakes int64     `json:"junk_handshakes"`
	JunkCertified  int64     `json:"junk_certified"`
	Warm           []attempt `json:"warm"`
	WarmFailed     int       `json:"warm_failed"`
	ColdDuring     []attempt `json:"cold_during"`
	ColdAfter      []attempt `json:"cold_after"`
	// ColdRecovery is the time from the flood's end (its last junk
	// handshake finished) to the cold hostname's first success, seconds; -1
	// if it never succeeded.
	ColdRecovery float64 `json:"cold_recovery_seconds"`
	Error        string  `json:"error,omitempty"`
}

func d67(args []string) {
	fs := flag.NewFlagSet("d67", flag.ExitOnError)
	addr := fs.String("addr", "", "one boxe-ingress replica, ip:port")
	junkSuffix := fs.String("junk-suffix", "", "junk names are 8080-j<random>.<suffix>")
	warm := fs.String("warm", "", "a hostname in use (certified before the flood)")
	cold := fs.String("cold", "", "a hostname no replica has certified")
	caFile := fs.String("ca", "/var/run/ingress-ca/ca.pem", "ingress serving CA")
	workers := fs.Int("workers", 16, "flood workers")
	duration := fs.Duration("duration", 20*time.Second, "flood duration")
	warmEvery := fs.Duration("warm-every", 250*time.Millisecond, "how often the warm hostname is tried during the flood")
	coldEvery := fs.Duration("cold-every", 4*time.Second, "how often the cold hostname is tried during the flood")
	afterEvery := fs.Duration("after-every", 100*time.Millisecond, "how often the cold hostname is tried after the flood")
	afterFor := fs.Duration("after-for", 15*time.Second, "how long it is tried after the flood")
	_ = fs.Parse(args)
	var s summary
	s.Workers, s.ColdRecovery = *workers, -1
	emit := func() {
		b, _ := json.Marshal(s)
		fmt.Println(string(b))
	}
	pem, err := os.ReadFile(*caFile)
	if err != nil {
		s.Error = err.Error()
		emit()
		os.Exit(1)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		s.Error = "no CA in " + *caFile
		emit()
		os.Exit(1)
	}

	// The warm hostname is certified on this replica first.
	if a := try(*addr, *warm, roots, time.Now()); !a.OK {
		s.Error = "warm hostname before the flood: " + a.Err
		emit()
		os.Exit(1)
	}

	start := time.Now()
	stop := make(chan struct{})
	var junk, certified atomic.Int64
	var wg sync.WaitGroup
	for range *workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				junk.Add(1)
				if junkHandshake(*addr, "8080-j"+randHex()+"."+*junkSuffix) {
					certified.Add(1)
				}
			}
		}()
	}
	var mu sync.Mutex
	var side sync.WaitGroup
	side.Add(2)
	go func() {
		defer side.Done()
		t := time.NewTicker(*warmEvery)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				a := try(*addr, *warm, roots, start)
				mu.Lock()
				s.Warm = append(s.Warm, a)
				mu.Unlock()
			}
		}
	}()
	go func() {
		defer side.Done()
		t := time.NewTicker(*coldEvery)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				a := try(*addr, *cold, roots, start)
				mu.Lock()
				s.ColdDuring = append(s.ColdDuring, a)
				mu.Unlock()
			}
		}
	}()
	time.Sleep(*duration)
	close(stop)
	wg.Wait()
	side.Wait()
	end := time.Now()
	s.FloodSeconds = end.Sub(start).Seconds()
	s.JunkHandshakes, s.JunkCertified = junk.Load(), certified.Load()
	for _, a := range s.Warm {
		if !a.OK {
			s.WarmFailed++
		}
	}
	for time.Since(end) < *afterFor {
		a := try(*addr, *cold, roots, start)
		s.ColdAfter = append(s.ColdAfter, a)
		if a.OK {
			s.ColdRecovery = a.At - s.FloodSeconds
			break
		}
		time.Sleep(*afterEvery)
	}
	emit()
}

func randHex() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// junkHandshake opens TLS for name without verifying, and reports whether
// the replica served a certificate.
func junkHandshake(addr, name string) bool {
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", addr,
		&tls.Config{ServerName: name, InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}}) //nolint:gosec // junk names only
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// try makes a verified handshake for name and one request.
func try(addr, name string, roots *x509.CertPool, start time.Time) attempt {
	a := attempt{}
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", addr,
		&tls.Config{ServerName: name, RootCAs: roots, NextProtos: []string{"http/1.1"}})
	a.At = time.Since(start).Seconds()
	if err != nil {
		a.Err = err.Error()
		return a
	}
	defer c.Close()
	if pc := c.ConnectionState().PeerCertificates; len(pc) > 0 {
		a.Serial = pc[0].SerialNumber.Text(16)
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: boxe-e2e-fm-flood\r\nConnection: close\r\n\r\n", name); err != nil {
		a.Err = err.Error()
		return a
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		a.Err = err.Error()
		return a
	}
	_ = resp.Body.Close()
	a.OK, a.Status = true, resp.StatusCode
	return a
}
