package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/websocket"
)

var (
	pkiDir  string
	gateway string
	passed  int
	failed  int
)

func check(name string, ok bool, detail string) {
	if ok {
		passed++
	} else {
		failed++
	}
	state := map[bool]string{true: "PASS", false: "FAIL"}[ok]
	fmt.Printf("%s %-34s %s\n", state, name, detail)
}

// tunnel is one CONNECT stream through the gateway, used as a net.Conn.
type tunnel struct {
	io.Reader
	io.WriteCloser
	closeRead func() error
}

func (t *tunnel) Close() error                     { t.WriteCloser.Close(); return t.closeRead() }
func (t *tunnel) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (t *tunnel) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (t *tunnel) SetDeadline(time.Time) error      { return nil }
func (t *tunnel) SetReadDeadline(time.Time) error  { return nil }
func (t *tunnel) SetWriteDeadline(time.Time) error { return nil }

func gatewayTLS(identity string) *tls.Config {
	cfg := &tls.Config{RootCAs: loadPool(pkiDir, "gateway-ca"), ServerName: "egress.boxe.test"}
	if identity != "" {
		cfg.Certificates = []tls.Certificate{loadPair(pkiDir, identity)}
	}
	return cfg
}

// connectH2 opens an HTTP/2 CONNECT tunnel to authority (an IP:port, as the
// node Tunnel sends it) presenting the given Sandbox Certificate.
func connectH2(identity, authority string) (net.Conn, int, error) {
	tr := &http2.Transport{
		TLSClientConfig: gatewayTLS(identity),
		DialTLSContext: func(ctx context.Context, _, _ string, cfg *tls.Config) (net.Conn, error) {
			return (&tls.Dialer{Config: cfg}).DialContext(ctx, "tcp", gateway)
		},
	}
	pr, pw := io.Pipe()
	req := &http.Request{Method: "CONNECT", URL: &url.URL{Scheme: "https", Host: authority}, Host: authority, Body: pr, Header: http.Header{}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	type res struct {
		r   *http.Response
		err error
	}
	ch := make(chan res, 1)
	go func() { r, err := tr.RoundTrip(req); ch <- res{r, err} }()
	select {
	case x := <-ch:
		if x.err != nil {
			return nil, 0, x.err
		}
		if x.r.StatusCode != 200 {
			b, _ := io.ReadAll(x.r.Body)
			return nil, x.r.StatusCode, fmt.Errorf("CONNECT %d: %s", x.r.StatusCode, strings.TrimSpace(string(b)))
		}
		return &tunnel{Reader: x.r.Body, WriteCloser: pw, closeRead: x.r.Body.Close}, 200, nil
	case <-ctx.Done():
		return nil, 0, errors.New("CONNECT timed out")
	}
}

// connectH1 opens an HTTP/1.1 CONNECT tunnel.
func connectH1(identity, authority string) (net.Conn, int, error) {
	cfg := gatewayTLS(identity)
	cfg.NextProtos = []string{"http/1.1"}
	c, err := tls.Dial("tcp", gateway, cfg)
	if err != nil {
		return nil, 0, err
	}
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", authority, authority)
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
	if err != nil {
		c.Close()
		return nil, 0, err
	}
	if resp.StatusCode != 200 {
		c.Close()
		return nil, resp.StatusCode, fmt.Errorf("CONNECT %d", resp.StatusCode)
	}
	return &bufConn{Conn: c, r: br}, 200, nil
}

type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// guestTLS starts TLS inside a tunnel the way a Guest would, trusting roots.
func guestTLS(c net.Conn, sni string, roots *x509.CertPool, alpn ...string) (*tls.Conn, error) {
	tc := tls.Client(c, &tls.Config{ServerName: sni, RootCAs: roots, NextProtos: alpn})
	done := make(chan error, 1)
	go func() { done <- tc.Handshake() }()
	select {
	case err := <-done:
		return tc, err
	case <-time.After(5 * time.Second):
		return nil, errors.New("handshake timed out")
	}
}

func issuer(tc *tls.Conn) string {
	return tc.ConnectionState().PeerCertificates[0].Issuer.CommonName
}

// httpOver sends one HTTP/1.1 request over an established conn.
func httpOver(c net.Conn, method, host, path string, body []byte) (*http.Response, map[string]any, error) {
	req, _ := http.NewRequest(method, "http://"+host+path, bytes.NewReader(body))
	req.Host = host
	req.Header.Set("authorization", "Bearer placeholder")
	if err := req.Write(c); err != nil {
		return nil, nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), req)
	if err != nil {
		return nil, nil, err
	}
	b, _ := io.ReadAll(resp.Body)
	m := map[string]any{}
	_ = json.Unmarshal(b, &m)
	if len(m) == 0 {
		m["raw"] = strings.TrimSpace(string(b))
	}
	return resp, m, nil
}

const bogus = "203.0.113.10" // TEST-NET-3: nothing answers here

func runClient(args []string) {
	fs := flag.NewFlagSet("client", flag.ExitOnError)
	fs.StringVar(&pkiDir, "pki", "run", "PKI directory")
	fs.StringVar(&gateway, "gateway", "envoy:8443", "gateway address")
	_ = fs.Parse(args)
	mitmCA, originCA := loadPool(pkiDir, "mitm-ca"), loadPool(pkiDir, "origin-ca")

	// --- tunnel authentication ---
	_, _, err := connectH2("", bogus+":443")
	check("tunnel: no client cert refused", err != nil, fmt.Sprint(err))
	_, _, err = connectH2("impostor", bogus+":443")
	check("tunnel: impostor CA refused", err != nil, fmt.Sprint(err))
	_, code, err := connectH2("sandbox-unknown", bogus+":443")
	check("tunnel: unknown sandbox refused", code == 403, fmt.Sprint(err))

	// --- inspected HTTPS, dialled at a bogus IP ---
	c, _, err := connectH2("sandbox-a", bogus+":443")
	if err == nil {
		var tc *tls.Conn
		tc, err = guestTLS(c, "api.test", mitmCA, "http/1.1")
		if err == nil {
			check("mitm: leaf minted for SNI", issuer(tc) == "boxe spike MITM CA" && tc.ConnectionState().PeerCertificates[0].DNSNames[0] == "api.test",
				"issuer="+issuer(tc))
			resp, m, err2 := httpOver(tc, "GET", "api.test", "/hello", nil)
			ok := err2 == nil && resp.StatusCode == 200 && m["tls"] == true && m["host"] == "api.test"
			check("mitm: reached real api.test by name", ok, fmt.Sprintf("status=%v body=%v err=%v", code0(resp), m, err2))
			check("ext_proc saw tunnel identity", m["x-spike-identity"] == "spiffe://boxe.local/ns/research/sandbox/a", fmt.Sprint(m["x-spike-identity"]))
			check("credential injected", m["authorization"] == "Bearer real-secret-for-a", fmt.Sprint(m["authorization"]))
			// Same TLS connection, Host naming another host: must be refused.
			resp, m, err2 = httpOver(tc, "GET", "plain.test", "/", nil)
			check("mitm: Host must equal SNI", err2 == nil && resp.StatusCode == 403, fmt.Sprintf("status=%v %v", code0(resp), m["raw"]))
		}
	}
	if err != nil {
		check("mitm: api.test", false, err.Error())
	}

	// --- body-mode switch ---
	payload := make([]byte, 100_000)
	_, _ = rand.Read(payload)
	sum := sha256.Sum256(payload)
	for _, p := range []struct{ path, wantSHA string }{{"/body", hex.EncodeToString(sum[:])}, {"/nobody", ""}} {
		c, _, err := connectH2("sandbox-a", bogus+":443")
		if err != nil {
			check("body "+p.path, false, err.Error())
			continue
		}
		tc, err := guestTLS(c, "api.test", mitmCA, "http/1.1")
		if err != nil {
			check("body "+p.path, false, err.Error())
			continue
		}
		resp, m, err := httpOver(tc, "POST", "api.test", p.path, payload)
		ok := err == nil && resp.StatusCode == 200 && m["body_bytes"] == float64(len(payload)) && m["x-spike-body-sha256"] == p.wantSHA
		check("ext_proc body only when asked: "+p.path, ok, fmt.Sprintf("status=%v origin_body=%v ext_proc_sha=%v", code0(resp), m["body_bytes"], m["x-spike-body-sha256"]))
	}

	// --- server-sent events stream through the MITM leg ---
	if c, _, err := connectH2("sandbox-a", bogus+":443"); err == nil {
		if tc, err := guestTLS(c, "api.test", mitmCA, "http/1.1"); err == nil {
			req, _ := http.NewRequest("GET", "http://api.test/sse", nil)
			_ = req.Write(tc)
			start := time.Now()
			resp, err := http.ReadResponse(bufio.NewReader(tc), req)
			var times []time.Duration
			if err == nil {
				sc := bufio.NewScanner(resp.Body)
				for sc.Scan() {
					if strings.HasPrefix(sc.Text(), "data:") {
						times = append(times, time.Since(start).Round(10*time.Millisecond))
					}
				}
			}
			ok := len(times) == 5 && times[0] < 500*time.Millisecond && times[4] > 2*time.Second
			check("sse streams unbuffered", ok, fmt.Sprintf("event arrival=%v err=%v", times, err))
		}
	}

	// --- WebSocket through the MITM leg ---
	if c, _, err := connectH2("sandbox-a", bogus+":443"); err == nil {
		if tc, err := guestTLS(c, "api.test", mitmCA, "http/1.1"); err == nil {
			cfg, _ := websocket.NewConfig("wss://api.test/ws", "https://api.test")
			ws, err := websocket.NewClient(cfg, tc)
			var reply string
			if err == nil {
				_ = websocket.Message.Send(ws, "hi from the guest")
				err = websocket.Message.Receive(ws, &reply)
			}
			check("websocket upgrade and echo", err == nil && reply == "echo: hi from the guest", fmt.Sprintf("reply=%q err=%v", reply, err))
		}
	}

	// --- passthrough: the client sees the origin's own certificate ---
	if c, _, err := connectH2("sandbox-a", bogus+":443"); err == nil {
		tc, err := guestTLS(c, "pass.test", originCA)
		line := ""
		if err == nil {
			line, _ = bufio.NewReader(tc).ReadString('\n')
		}
		check("passthrough: origin cert, untouched", err == nil && issuer(tc) == "boxe spike origin CA" && strings.HasPrefix(line, "hello from pass.test"),
			fmt.Sprintf("line=%q err=%v", strings.TrimSpace(line), err))
	}

	// --- wildcard passthrough rule (*.wild.test): reaches the origin, unread ---
	if c, _, err := connectH2("sandbox-a", bogus+":443"); err == nil {
		// The origin has no certificate for a.wild.test; skipping verification
		// here only shows which chain was chosen: an inspected connection would
		// present a MITM-CA leaf, a passthrough one the origin's own.
		tc := tls.Client(c, &tls.Config{ServerName: "a.wild.test", InsecureSkipVerify: true})
		err := tc.Handshake()
		iss := ""
		if err == nil {
			iss = issuer(tc)
		}
		check("wildcard rule: *.wild.test passed through", err == nil && iss == "boxe spike origin CA", fmt.Sprintf("issuer=%q err=%v", iss, err))
	}
	if c, _, err := connectH2("sandbox-a", bogus+":443"); err == nil {
		_, err := guestTLS(c, "a.b.wild.test", mitmCA)
		check("wildcard covers one label only", err != nil, fmt.Sprint(err))
	}

	// --- cleartext HTTP over an HTTP/1.1 CONNECT ---
	if c, _, err := connectH1("sandbox-a", bogus+":80"); err == nil {
		resp, m, err := httpOver(c, "GET", "plain.test", "/plain", nil)
		check("cleartext: plain.test by name (h1 CONNECT)", err == nil && resp.StatusCode == 200 && m["tls"] == false && m["host"] == "plain.test",
			fmt.Sprintf("status=%v body=%v err=%v", code0(resp), m, err))
	} else {
		check("cleartext: plain.test", false, err.Error())
	}

	// --- uncovered name and missing SNI are closed ---
	if c, _, err := connectH2("sandbox-a", bogus+":443"); err == nil {
		_, err := guestTLS(c, "deny.test", mitmCA)
		check("uncovered SNI closed", err != nil, fmt.Sprint(err))
	}
	if c, _, err := connectH2("sandbox-a", bogus+":443"); err == nil {
		tc := tls.Client(c, &tls.Config{InsecureSkipVerify: true})
		done := make(chan error, 1)
		go func() { done <- tc.Handshake() }()
		var herr error
		select {
		case herr = <-done:
		case <-time.After(5 * time.Second):
			herr = errors.New("timed out")
		}
		check("TLS without SNI closed", herr != nil, fmt.Sprint(herr))
	}

	// --- the same host, a different policy: per-Sandbox chain selection ---
	if c, _, err := connectH2("sandbox-b", bogus+":443"); err == nil {
		tc, err := guestTLS(c, "api.test", originCA, "http/1.1")
		ok := err == nil && issuer(tc) == "boxe spike origin CA"
		detail := fmt.Sprint(err)
		if err == nil {
			detail = "issuer=" + issuer(tc)
		}
		check("sandbox b: api.test passed through", ok, detail)
	}
	if c, _, err := connectH1("sandbox-b", bogus+":80"); err == nil {
		resp, m, err := httpOver(c, "GET", "plain.test", "/", nil)
		check("sandbox b: plain.test denied", err == nil && resp.StatusCode == 403, fmt.Sprintf("status=%v %v", code0(resp), m["raw"]))
	}

	fmt.Printf("SUMMARY %d passed, %d failed\n", passed, failed)
	if failed > 0 {
		log.Fatal("failures")
	}
}

func code0(r *http.Response) int {
	if r == nil {
		return 0
	}
	return r.StatusCode
}
