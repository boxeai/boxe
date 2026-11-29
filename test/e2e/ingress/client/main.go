// Command client is the Ingress Gateway e2e's Caller and test issuer
// (test/e2e/ingress_test.go).
//
//	client serve                 sleep, for kubectl exec
//	client get [flags]           one HTTPS request to the gateway, printed as JSON
//	client issuer -dir D         serve D/openid-configuration and D/jwks.json
//	                             over HTTPS with D/tls.crt and D/tls.key
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type result struct {
	Status   int               `json:"status"`
	Reason   string            `json:"reason,omitempty"`
	Proto    string            `json:"proto,omitempty"`
	Headers  map[string]string `json:"headers,omitempty"`
	Body     string            `json:"body,omitempty"`
	PeerCert string            `json:"peer_cert,omitempty"`
	Err      string            `json:"err,omitempty"`
}

type headerFlags []string

func (h *headerFlags) String() string     { return strings.Join(*h, ",") }
func (h *headerFlags) Set(v string) error { *h = append(*h, v); return nil }

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: client serve|get|issuer")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "serve":
		for {
			time.Sleep(time.Hour)
		}
	case "get":
		get(os.Args[2:])
	case "issuer":
		issuer(os.Args[2:])
	default:
		os.Exit(2)
	}
}

func get(args []string) {
	fs := flag.NewFlagSet("get", flag.ExitOnError)
	addr := fs.String("addr", "boxe-ingress.boxe-system.svc:443", "gateway address")
	host := fs.String("host", "", "ingress hostname (SNI and Host)")
	path := fs.String("path", "/", "request path")
	ca := fs.String("ca", "/var/run/ingress-ca/ca.pem", "the ingress serving CA")
	cert := fs.String("cert", "", "credential bundle (key and certificate PEM) to present")
	certData := fs.String("certdata", "", "the same, base64-encoded, instead of a file")
	token := fs.String("token", "", "Sandbox Token for boxe-sandbox-token")
	h2 := fs.Bool("h2", false, "HTTP/2 (default HTTP/1.1)")
	sni := fs.String("sni", "", "TLS server name if not host")
	timeout := fs.Duration("timeout", 30*time.Second, "request timeout")
	var hdrs headerFlags
	fs.Var(&hdrs, "header", "extra request header name:value (repeatable)")
	_ = fs.Parse(args)
	out := func(r result) {
		b, _ := json.Marshal(r)
		fmt.Println(string(b))
	}
	pem, err := os.ReadFile(*ca)
	if err != nil {
		out(result{Err: err.Error()})
		return
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pem)
	serverName := *host
	if *sni != "" {
		serverName = *sni
	}
	tc := &tls.Config{RootCAs: roots, ServerName: serverName, MinVersion: tls.VersionTLS12}
	if *h2 {
		tc.NextProtos = []string{"h2"}
	} else {
		tc.NextProtos = []string{"http/1.1"}
	}
	if *cert != "" || *certData != "" {
		b, err := os.ReadFile(*cert)
		if *certData != "" {
			b, err = base64.StdEncoding.DecodeString(*certData)
		}
		if err != nil {
			out(result{Err: err.Error()})
			return
		}
		pair, err := tls.X509KeyPair(b, b)
		if err != nil {
			out(result{Err: err.Error()})
			return
		}
		// Always present it, even when it does not chain to the CAs the
		// server names (Go would otherwise send none).
		tc.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &pair, nil }
	}
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", *addr)
	}
	tr := &http.Transport{DialContext: dial, TLSClientConfig: tc, ForceAttemptHTTP2: *h2, DisableKeepAlives: true}
	c := &http.Client{Transport: tr, Timeout: *timeout}
	req, err := http.NewRequest(http.MethodGet, "https://"+*host+*path, nil)
	if err != nil {
		out(result{Err: err.Error()})
		return
	}
	for _, h := range hdrs {
		k, v, _ := strings.Cut(h, ":")
		req.Header.Add(k, v)
	}
	if *token != "" {
		req.Header.Set("boxe-sandbox-token", *token)
	}
	resp, err := c.Do(req)
	if err != nil {
		out(result{Err: err.Error()})
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	r := result{Status: resp.StatusCode, Reason: resp.Header.Get("boxe-deny-reason"), Proto: resp.Proto,
		Headers: map[string]string{}, Body: string(body)}
	for k := range resp.Header {
		r.Headers[strings.ToLower(k)] = resp.Header.Get(k)
	}
	if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
		r.PeerCert = strings.Join(resp.TLS.PeerCertificates[0].DNSNames, ",")
	}
	out(r)
}

func issuer(args []string) {
	fs := flag.NewFlagSet("issuer", flag.ExitOnError)
	dir := fs.String("dir", "/var/run/issuer", "directory with tls.crt, tls.key, openid-configuration, jwks.json")
	listen := fs.String("listen", ":8443", "listen address")
	_ = fs.Parse(args)
	serve := func(file string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			b, err := os.ReadFile(filepath.Join(*dir, file))
			if err != nil {
				http.Error(w, err.Error(), 500)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(b)
		}
	}
	mux := http.NewServeMux()
	mux.Handle("GET /.well-known/openid-configuration", serve("openid-configuration"))
	mux.Handle("GET /openid/v1/jwks", serve("jwks.json"))
	srv := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	if err := srv.ListenAndServeTLS(filepath.Join(*dir, "tls.crt"), filepath.Join(*dir, "tls.key")); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
