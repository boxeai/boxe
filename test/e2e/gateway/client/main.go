// Command client drives the Egress Gateway end-to-end test
// (test/e2e/gateway_test.go) in place of the node Tunnel. It runs as
// boxe-node (service account, host network, on a sandbox node), so the
// identity service issues it genuine Sandbox Certificates for Sandboxes on
// its node:
//
//	client serve   block until terminated, for kubectl exec
//	client mint    get a Sandbox Certificate for a pod and keep its key and
//	               chain under -out
//	client probe   open one HTTP/2 CONNECT with a kept certificate, as the
//	               contract's Tunnel does, then speak one inner protocol
//	               (TLS, HTTP, raw bytes) the way a Guest would, and print one
//	               JSON line of what happened
//	client hold    keep an inspected and a passthrough tunnel open, using
//	               both every interval, and print a JSON line per tick
package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	identityv1 "github.com/boxeai/boxe/api/proto/boxe/identity/v1"
	"github.com/boxeai/boxe/internal/h2conn"
	"github.com/boxeai/boxe/internal/spiffeid"
	"github.com/boxeai/boxe/internal/tlsconfig"
)

const (
	componentBundle = "/var/run/boxe-id/ca.pem"
	credBundle      = "/var/run/boxe-id/credentialbundle.pem"
	trustDomain     = "boxe.local"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: client serve|mint|probe|hold|get [flags]")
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
	case "mint":
		out, err = mint(os.Args[2:])
	case "probe":
		out, err = probe(os.Args[2:])
	case "hold":
		err = hold(os.Args[2:])
	case "get":
		err = get(os.Args[2:])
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

type mintResult struct {
	OK         bool   `json:"ok"`
	Code       string `json:"code,omitempty"`
	Message    string `json:"message,omitempty"`
	SPIFFEID   string `json:"spiffe_id,omitempty"`
	SandboxUID string `json:"sandbox_uid,omitempty"`
	PodUID     string `json:"pod_uid,omitempty"`
	CertSHA256 string `json:"cert_sha256,omitempty"`
}

func mint(args []string) (*mintResult, error) {
	fs := flag.NewFlagSet("mint", flag.ExitOnError)
	addr := fs.String("addr", "boxe-identity.boxe-system.svc:9443", "identity service")
	podNS := fs.String("pod-namespace", "", "")
	podName := fs.String("pod-name", "", "")
	podUID := fs.String("pod-uid", "", "")
	out := fs.String("out", "", "directory for key.pem and chain.pem")
	_ = fs.Parse(args)
	src, err := tlsconfig.NewSource(credBundle, componentBundle)
	if err != nil {
		return nil, err
	}
	serverID := spiffeid.MustComponent(trustDomain, "boxe-system", "boxe-identity")
	conn, err := grpc.NewClient(*addr, grpc.WithTransportCredentials(credentials.NewTLS(src.ClientConfig(tlsconfig.AuthorizeIDs(serverID)))))
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := identityv1.NewIdentityServiceClient(conn).MintSandboxCertificate(ctx, &identityv1.MintSandboxCertificateRequest{
		PodNamespace: *podNS, PodName: *podName, PodUid: *podUID, CertificateSigningRequest: csr,
	})
	if err != nil {
		st := status.Convert(err)
		return &mintResult{Code: st.Code().String(), Message: st.Message()}, nil
	}
	if err := os.MkdirAll(*out, 0o700); err != nil {
		return nil, err
	}
	var chain []byte
	for _, der := range resp.CertificateChain {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	if err := os.WriteFile(filepath.Join(*out, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(*out, "chain.pem"), chain, 0o600); err != nil {
		return nil, err
	}
	sum := sha256.Sum256(resp.CertificateChain[0])
	return &mintResult{OK: true, SPIFFEID: resp.Identity.SpiffeId, SandboxUID: resp.Identity.SandboxUid,
		PodUID: resp.Identity.PodUid, CertSHA256: hex.EncodeToString(sum[:])}, nil
}

// clientCert is the kept certificate in dir; "none" presents none, and
// "selfsigned" a certificate from a CA the gateway does not trust.
func clientCert(dir string) ([]tls.Certificate, error) {
	switch dir {
	case "none":
		return nil, nil
	case "selfsigned":
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		u, _ := url.Parse("spiffe://boxe.local/ns/x/sandbox/impostor")
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "impostor"},
			NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), URIs: []*url.URL{u},
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, BasicConstraintsValid: true}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
		if err != nil {
			return nil, err
		}
		return []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, nil
	}
	pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "chain.pem"), filepath.Join(dir, "key.pem"))
	if err != nil {
		return nil, err
	}
	return []tls.Certificate{pair}, nil
}

// gatewayTLS verifies the gateway as the contract says: its component
// certificate chains to the component bundle and names boxe-egress.
func gatewayTLS(certs []tls.Certificate) (*tls.Config, error) {
	b, err := os.ReadFile(componentBundle)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(b)
	want := spiffeid.MustComponent(trustDomain, "boxe-system", "boxe-egress")
	return &tls.Config{
		MinVersion: tls.VersionTLS13, NextProtos: []string{"h2"}, ServerName: "boxe-egress.boxe-system.svc",
		Certificates:       certs,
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

// connect opens one CONNECT to authority over a new HTTP/2 connection.
func connect(gateway string, certs []tls.Certificate, authority string) (net.Conn, connectResult) {
	cfg, err := gatewayTLS(certs)
	if err != nil {
		return nil, connectResult{Error: err.Error()}
	}
	pr, pw := io.Pipe()
	req := &http.Request{Method: "CONNECT", URL: &url.URL{Scheme: "https", Host: authority}, Host: authority, Body: pr, Header: http.Header{}}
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
			ch <- res{err: err}
			return
		}
		r, err := cc.RoundTrip(req)
		if err != nil {
			_ = cc.Close()
		}
		ch <- res{r, cc, err}
	}()
	select {
	case x := <-ch:
		if x.err != nil {
			return nil, connectResult{Error: x.err.Error()}
		}
		if x.r.StatusCode != 200 {
			_ = x.r.Body.Close()
			_ = x.cc.Close()
			return nil, connectResult{Status: x.r.StatusCode, Reason: x.r.Header.Get("boxe-deny-reason")}
		}
		return &tunnel{Reader: x.r.Body, WriteCloser: pw, closeRead: x.r.Body.Close, cc: x.cc}, connectResult{Status: 200}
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
	cert := fs.String("cert", "", "certificate directory, none or selfsigned")
	authority := fs.String("authority", "203.0.113.10:443", "CONNECT :authority (the Guest's original destination)")
	inner := fs.String("inner", "none", "none, tls, http or raw")
	sni := fs.String("sni", "", "TLS server name (empty: none)")
	rootFiles := fs.String("roots", "/var/run/boxe-id/mitm-ca.pem,/etc/upstream-ca/ca.pem", "PEM files the Guest trusts")
	host := fs.String("host", "", "HTTP Host; with -inner tls, send one HTTP/1.1 request")
	path := fs.String("path", "/", "HTTP path")
	line := fs.Bool("line", false, "with -inner tls, read a greeting line and echo one line (passthrough origin)")
	raw := fs.String("raw", "", "bytes to send for -inner raw")
	delay := fs.Duration("delay", 0, "with -host, wait this long after the handshake before the request")
	_ = fs.Parse(args)
	certs, err := clientCert(*cert)
	if err != nil {
		return nil, err
	}
	c, cr := connect(*gateway, certs, *authority)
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
	err := within(10*time.Second, func() error { var e error; resp, e = http.ReadResponse(br, req); return e })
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

// hold keeps one inspected connection (HTTP/1.1 keep-alive, one request per
// tick) and one passthrough connection (one echoed line per tick) open for
// -duration, printing a tick per -interval.
func hold(args []string) error {
	fs := flag.NewFlagSet("hold", flag.ExitOnError)
	gateway := fs.String("gateway", "boxe-egress.boxe-system.svc:8443", "")
	cert := fs.String("cert", "", "")
	inspectName := fs.String("inspect", "", "server name of the inspected host")
	passName := fs.String("pass", "", "server name of the passthrough host")
	duration := fs.Duration("duration", 40*time.Second, "")
	interval := fs.Duration("interval", time.Second, "")
	_ = fs.Parse(args)
	certs, err := clientCert(*cert)
	if err != nil {
		return err
	}
	ic, cr := connect(*gateway, certs, "203.0.113.10:443")
	if ic == nil {
		return fmt.Errorf("inspect CONNECT: %+v", cr)
	}
	itls := tls.Client(ic, &tls.Config{ServerName: *inspectName, RootCAs: roots("/var/run/boxe-id/mitm-ca.pem"), NextProtos: []string{"http/1.1"}})
	if err := within(10*time.Second, itls.Handshake); err != nil {
		return fmt.Errorf("inspect handshake: %w", err)
	}
	ibr := bufio.NewReader(itls)
	pc, cr := connect(*gateway, certs, "203.0.113.10:443")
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
			if err := within(5*time.Second, func() error { var e error; resp, e = http.ReadResponse(ibr, req); return e }); err != nil {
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
