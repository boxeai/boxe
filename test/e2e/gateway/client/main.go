// Command client drives the Egress Gateway end-to-end test
// (test/e2e/gateway_test.go). It runs inside each Sandbox pod (and in a
// non-Sandbox client pod for negative auth checks), opening HTTP/2 CONNECT
// streams to boxe-egress:8443 authenticated with a projected ServiceAccount
// Bearer token:
//
//	client serve   block until terminated, for kubectl exec
//	client probe   open one HTTP/2 CONNECT with a bearer token, then speak
//	               one inner protocol (TLS, HTTP, raw bytes) and print one
//	               JSON line of what happened
//	client hold    keep an inspected and a passthrough tunnel open, using
//	               both every interval, and print a JSON line per tick
//	client get     plain HTTP GET (Envoy stats on a pod IP)
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/boxeai/boxe/internal/h2conn"
	"github.com/boxeai/boxe/internal/spiffeid"
	"github.com/boxeai/boxe/internal/tlsconfig"
)

const (
	defaultCAFile    = "/var/run/boxe-forwarder/ca.pem"
	defaultTokenFile = "/var/run/boxe-forwarder/token"
	trustDomain      = "boxe.local"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: client serve|probe|hold|get|token [flags]")
		os.Exit(2)
	}
	var out any
	var err error
	switch os.Args[1] {
	case "serve":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		<-ctx.Done()
		return
	case "probe":
		out, err = probe(os.Args[2:])
	case "hold":
		err = hold(os.Args[2:])
	case "get":
		err = get(os.Args[2:])
	case "token":
		path := defaultTokenFile
		if len(os.Args) > 2 {
			path = os.Args[2]
		}
		var b []byte
		b, err = os.ReadFile(path)
		if err == nil {
			fmt.Println(strings.TrimSpace(string(b)))
		}
	default:
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if out != nil {
		_ = json.NewEncoder(os.Stdout).Encode(out)
	}
}

func resolveToken(spec string) (string, error) {
	switch spec {
	case "none":
		return "", nil
	case "invalid":
		return "not-a-valid-jwt", nil
	}
	if strings.HasPrefix(spec, "raw:") {
		return strings.TrimPrefix(spec, "raw:"), nil
	}
	b, err := os.ReadFile(spec)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// gatewayTLS verifies the gateway: its component certificate chains to caFile
// and names boxe-egress.
func gatewayTLS(caFile string) (*tls.Config, error) {
	b, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(b)
	want := spiffeid.MustComponent(trustDomain, "boxe-system", "boxe-egress")
	return &tls.Config{
		MinVersion: tls.VersionTLS13, NextProtos: []string{"h2"}, ServerName: "boxe-egress.boxe-system.svc",
		InsecureSkipVerify: true, //nolint:gosec // verified below, by SPIFFE ID
		VerifyConnection: func(cs tls.ConnectionState) error {
			id, err := tlsconfig.Verify(cs.PeerCertificates, roots, x509.ExtKeyUsageServerAuth, time.Now())
			if err != nil {
				return err
			}
			if id != want {
				return fmt.Errorf("gateway is %s, want %s", id, want)
			}
			return nil
		},
	}, nil
}

// tunnel is one CONNECT stream used as a net.Conn.
type tunnel struct {
	io.Reader
	io.WriteCloser
	closeRead func() error
	cc        *http.ClientConn
}

func (t *tunnel) Close() error {
	_ = t.WriteCloser.Close()
	err := t.closeRead()
	_ = t.cc.Close()
	return err
}
func (t *tunnel) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (t *tunnel) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (t *tunnel) SetDeadline(time.Time) error      { return nil }
func (t *tunnel) SetReadDeadline(time.Time) error  { return nil }
func (t *tunnel) SetWriteDeadline(time.Time) error { return nil }

type connectResult struct {
	Status int    `json:"connect_status"`
	Reason string `json:"connect_reason,omitempty"`
	Error  string `json:"connect_error,omitempty"`
}

// connect opens one classic HTTP/2 CONNECT to authority over a new TLS 1.3 + h2 connection.
func connect(gateway, caFile, token, authority string) (net.Conn, connectResult) {
	cfg, err := gatewayTLS(caFile)
	if err != nil {
		return nil, connectResult{Error: err.Error()}
	}
	pr, pw := io.Pipe()
	hdr := http.Header{}
	if token != "" {
		hdr.Set("Proxy-Authorization", "Bearer "+token)
	}
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Host: authority}, Host: authority, Body: pr, Header: hdr}
	type res struct {
		r   *http.Response
		cc  *http.ClientConn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		c, err := (&tls.Dialer{Config: cfg}).Dial("tcp", gateway)
		if err != nil {
			ch <- res{err: err}
			return
		}
		cc, err := h2conn.NewClient(http.HTTP2Config{}).NewClientConn(c.(*tls.Conn))
		if err != nil {
			_ = c.Close()
			ch <- res{err: err}
			return
		}
		r, err := cc.RoundTrip(req) //nolint:bodyclose // closed on error below, on non-200 in select, or by tunnel.closeRead on 200
		if err != nil {
			if r != nil && r.Body != nil {
				_ = r.Body.Close()
			}
			_ = cc.Close()
		}
		ch <- res{r, cc, err}
	}()
	select {
	case x := <-ch:
		if x.err != nil {
			return nil, connectResult{Error: x.err.Error()}
		}
		if x.r.StatusCode != http.StatusOK {
			_ = x.r.Body.Close()
			_ = x.cc.Close()
			return nil, connectResult{Status: x.r.StatusCode, Reason: x.r.Header.Get("boxe-deny-reason")}
		}
		return &tunnel{Reader: x.r.Body, WriteCloser: pw, closeRead: x.r.Body.Close, cc: x.cc}, connectResult{Status: http.StatusOK}
	case <-time.After(10 * time.Second):
		return nil, connectResult{Error: "CONNECT timed out"}
	}
}

type probeResult struct {
	connectResult
	TLSError      string         `json:"tls_error,omitempty"`
	TLSIssuer     string         `json:"tls_issuer,omitempty"`
	TLSNames      []string       `json:"tls_names,omitempty"`
	TLSVerified   bool           `json:"tls_verified,omitempty"`
	Hello         string         `json:"hello,omitempty"`
	Echo          string         `json:"echo,omitempty"`
	HTTPStatus    int            `json:"http_status,omitempty"`
	HTTPReason    string         `json:"http_reason,omitempty"`
	HTTPConnClose bool           `json:"http_conn_close,omitempty"`
	HTTPBody      map[string]any `json:"http_body,omitempty"`
	HTTPError     string         `json:"http_error,omitempty"`
	RawReply      string         `json:"raw_reply,omitempty"`
	Closed        bool           `json:"closed,omitempty"`
}

func roots(files string) *x509.CertPool {
	pool := x509.NewCertPool()
	for _, f := range strings.Split(files, ",") {
		if b, err := os.ReadFile(f); err == nil {
			pool.AppendCertsFromPEM(b)
		}
	}
	return pool
}

func probe(args []string) (*probeResult, error) {
	fs := flag.NewFlagSet("probe", flag.ExitOnError)
	gateway := fs.String("gateway", "boxe-egress.boxe-system.svc:8443", "gateway address")
	caFile := fs.String("ca", defaultCAFile, "component CA bundle")
	tokenSpec := fs.String("token", defaultTokenFile, "token file path, none, invalid, or raw:<token>")
	authority := fs.String("authority", "203.0.113.10:443", "CONNECT :authority (the Guest's original destination)")
	inner := fs.String("inner", "none", "none, tls, http or raw")
	sni := fs.String("sni", "", "TLS server name (empty: none)")
	rootFiles := fs.String("roots", "/var/run/boxe-forwarder/mitm-ca.pem,/etc/upstream-ca/ca.pem", "PEM files the Guest trusts")
	host := fs.String("host", "", "HTTP Host; with -inner tls, send one HTTP/1.1 request")
	path := fs.String("path", "/", "HTTP path")
	line := fs.Bool("line", false, "with -inner tls, read a greeting line and echo one line (passthrough origin)")
	raw := fs.String("raw", "", "bytes to send for -inner raw")
	delay := fs.Duration("delay", 0, "with -host, wait this long after the handshake before the request")
	_ = fs.Parse(args)
	tok, err := resolveToken(*tokenSpec)
	if err != nil {
		return nil, err
	}
	c, cr := connect(*gateway, *caFile, tok, *authority)
	r := &probeResult{connectResult: cr}
	if c == nil {
		return r, nil
	}
	defer c.Close()
	switch *inner {
	case "none":
	case "tls":
		tc := tls.Client(c, &tls.Config{ServerName: *sni, InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}}) //nolint:gosec // verified below
		if err := within(10*time.Second, tc.Handshake); err != nil {
			r.TLSError, r.Closed = err.Error(), true
			return r, nil
		}
		st := tc.ConnectionState()
		leaf := st.PeerCertificates[0]
		r.TLSIssuer, r.TLSNames = leaf.Issuer.CommonName, leaf.DNSNames
		inter := x509.NewCertPool()
		for _, ic := range st.PeerCertificates[1:] {
			inter.AddCert(ic)
		}
		_, verr := leaf.Verify(x509.VerifyOptions{Roots: roots(*rootFiles), Intermediates: inter, DNSName: *sni})
		r.TLSVerified = verr == nil
		br := bufio.NewReader(tc)
		if *line {
			_ = within(5*time.Second, func() error { r.Hello, err = br.ReadString('\n'); return err })
			fmt.Fprintf(tc, "ping\n")
			_ = within(5*time.Second, func() error { r.Echo, err = br.ReadString('\n'); return err })
			r.Hello, r.Echo = strings.TrimSpace(r.Hello), strings.TrimSpace(r.Echo)
		}
		if *host != "" {
			time.Sleep(*delay)
			httpOnce(tc, br, *host, *path, r)
		}
	case "http":
		httpOnce(c, bufio.NewReader(c), *host, *path, r)
	case "raw":
		_, _ = c.Write([]byte(*raw))
		buf := make([]byte, 256)
		var n int
		err := within(5*time.Second, func() error { var e error; n, e = c.Read(buf); return e })
		r.RawReply = string(buf[:n])
		r.Closed = err != nil
	}
	return r, nil
}

func httpOnce(c net.Conn, br *bufio.Reader, host, path string, r *probeResult) {
	req, _ := http.NewRequest("GET", "http://"+host+path, nil)
	req.Host = host
	req.Header.Set("X-Request-Id", "guest-chosen-id")
	if err := req.Write(c); err != nil {
		r.HTTPError = err.Error()
		return
	}
	var resp *http.Response
	err := within(10*time.Second, func() error { var e error; resp, e = http.ReadResponse(br, req); return e }) //nolint:bodyclose // closed on line 315 below
	if err != nil {
		r.HTTPError, r.Closed = err.Error(), true
		return
	}
	defer resp.Body.Close()
	r.HTTPStatus, r.HTTPReason, r.HTTPConnClose = resp.StatusCode, resp.Header.Get("boxe-deny-reason"), resp.Close
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	m := map[string]any{}
	if json.Unmarshal(body, &m) == nil {
		r.HTTPBody = m
	} else if len(body) > 0 {
		r.HTTPBody = map[string]any{"raw": string(body[:min(len(body), 200)])}
	}
}

func within(d time.Duration, f func() error) error {
	ch := make(chan error, 1)
	go func() { ch <- f() }()
	select {
	case err := <-ch:
		return err
	case <-time.After(d):
		return errors.New("timed out")
	}
}

type tick struct {
	T             int    `json:"t"`
	InspectStatus int    `json:"inspect_status"`
	InspectClose  bool   `json:"inspect_conn_close,omitempty"`
	InspectError  string `json:"inspect_error,omitempty"`
	PassEcho      string `json:"pass_echo,omitempty"`
	PassError     string `json:"pass_error,omitempty"`
}

func hold(args []string) error {
	fs := flag.NewFlagSet("hold", flag.ExitOnError)
	gateway := fs.String("gateway", "boxe-egress.boxe-system.svc:8443", "")
	caFile := fs.String("ca", defaultCAFile, "")
	tokenSpec := fs.String("token", defaultTokenFile, "")
	inspectName := fs.String("inspect", "", "server name of the inspected host")
	passName := fs.String("pass", "", "server name of the passthrough host")
	duration := fs.Duration("duration", 40*time.Second, "")
	interval := fs.Duration("interval", time.Second, "")
	_ = fs.Parse(args)
	tok, err := resolveToken(*tokenSpec)
	if err != nil {
		return err
	}
	ic, cr := connect(*gateway, *caFile, tok, "203.0.113.10:443")
	if ic == nil {
		return fmt.Errorf("inspect CONNECT: %+v", cr)
	}
	itls := tls.Client(ic, &tls.Config{ServerName: *inspectName, RootCAs: roots("/var/run/boxe-forwarder/mitm-ca.pem"), NextProtos: []string{"http/1.1"}})
	if err := within(10*time.Second, itls.Handshake); err != nil {
		return fmt.Errorf("inspect handshake: %w", err)
	}
	ibr := bufio.NewReader(itls)
	pc, cr := connect(*gateway, *caFile, tok, "203.0.113.10:443")
	if pc == nil {
		return fmt.Errorf("passthrough CONNECT: %+v", cr)
	}
	ptls := tls.Client(pc, &tls.Config{ServerName: *passName, RootCAs: roots("/etc/upstream-ca/ca.pem")})
	if err := within(10*time.Second, ptls.Handshake); err != nil {
		return fmt.Errorf("passthrough handshake: %w", err)
	}
	pbr := bufio.NewReader(ptls)
	if err := within(5*time.Second, func() error { _, e := pbr.ReadString('\n'); return e }); err != nil {
		return fmt.Errorf("passthrough greeting: %w", err)
	}
	enc := json.NewEncoder(os.Stdout)
	start := time.Now()
	for i := 0; time.Since(start) < *duration; i++ {
		tk := tick{T: int(time.Since(start).Seconds())}
		req, _ := http.NewRequest("GET", "http://"+*inspectName+fmt.Sprintf("/hold/%d", i), nil)
		if err := req.Write(itls); err != nil {
			tk.InspectError = err.Error()
		} else {
			var resp *http.Response
			if err := within(5*time.Second, func() error { var e error; resp, e = http.ReadResponse(ibr, req); return e }); err != nil { //nolint:bodyclose // closed in else branch below
				tk.InspectError = err.Error()
			} else {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				tk.InspectStatus, tk.InspectClose = resp.StatusCode, resp.Close
			}
		}
		fmt.Fprintf(ptls, "tick %d\n", i)
		if err := within(5*time.Second, func() error { s, e := pbr.ReadString('\n'); tk.PassEcho = strings.TrimSpace(s); return e }); err != nil {
			tk.PassError = err.Error()
		}
		_ = enc.Encode(tk)
		time.Sleep(*interval)
	}
	return nil
}

// get prints the body of one plain HTTP GET (Envoy's stats on a pod IP).
func get(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: client get URL")
	}
	c := &http.Client{Timeout: 10 * time.Second}
	resp, err := c.Get(args[0])
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, err = io.Copy(os.Stdout, resp.Body)
	return err
}
