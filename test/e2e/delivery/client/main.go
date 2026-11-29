// Command client drives the ingress delivery end-to-end test
// (test/e2e/delivery_test.go) in place of the Ingress Gateway (P4.4), which
// does not exist yet. Run as service account boxe-ingress in boxe-system,
// its podCertificate carries the gateway's exact SPIFFE ID.
//
//	client serve   block until terminated, for kubectl exec
//	client probe   open one HTTP/2 CONNECT to a node's delivery listener,
//	               send -send, half-close, read what comes back, and print
//	               one JSON line of what happened
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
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
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/http2"

	"github.com/samueltorres/boxe/internal/spiffeid"
	"github.com/samueltorres/boxe/internal/tlsconfig"
)

const (
	componentBundle = "/var/run/boxe-id/ca.pem"
	credBundle      = "/var/run/boxe-id/credentialbundle.pem"
	trustDomain     = "boxe.local"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: client serve|probe [flags]")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "serve":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		<-ctx.Done()
	case "probe":
		_ = json.NewEncoder(os.Stdout).Encode(probe(os.Args[2:]))
	default:
		os.Exit(2)
	}
}

// Result is one probe.
type Result struct {
	Handshake  string `json:"handshake"` // "ok" or the error
	PeerID     string `json:"peer_id,omitempty"`
	Status     int    `json:"status,omitempty"`
	Reason     string `json:"reason,omitempty"`
	DeliveryID string `json:"delivery_id,omitempty"`
	Body       string `json:"body,omitempty"`
	BodyErr    string `json:"body_err,omitempty"`
	Err        string `json:"err,omitempty"`
}

// selfSigned is the ingress gateway's SPIFFE ID under a CA nobody trusts.
func selfSigned() (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "forged"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	ca, _ := x509.ParseCertificate(caDER)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	id := spiffeid.MustComponent(trustDomain, "boxe-system", "boxe-ingress")
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), URIs: []*url.URL{id.URL()}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, key)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der, caDER}, PrivateKey: leafKey}, nil
}

func probe(args []string) Result {
	fs := flag.NewFlagSet("probe", flag.ExitOnError)
	addr := fs.String("addr", "", "node delivery listener host:port")
	certMode := fs.String("cert", "pod", "pod, selfsigned or none")
	ns := fs.String("namespace", "", "")
	name := fs.String("name", "", "")
	sbxUID := fs.String("sandbox-uid", "", "")
	podUID := fs.String("pod-uid", "", "")
	port := fs.Int("port", 0, "")
	send := fs.String("send", "", "bytes to send (\\r\\n escapes), then END_STREAM")
	_ = fs.Parse(args)

	var res Result
	roots := x509.NewCertPool()
	pemCA, err := os.ReadFile(componentBundle)
	if err != nil || !roots.AppendCertsFromPEM(pemCA) {
		res.Err = fmt.Sprintf("component trust bundle: %v", err)
		return res
	}
	nodeID := spiffeid.MustComponent(trustDomain, "boxe-system", "boxe-node")
	cfg := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h2"},
		InsecureSkipVerify: true, //nolint:gosec // verified in VerifyConnection by SPIFFE ID
		VerifyConnection: func(cs tls.ConnectionState) error {
			id, err := tlsconfig.Verify(cs.PeerCertificates, roots, x509.ExtKeyUsageServerAuth, time.Now())
			if err != nil {
				return err
			}
			if id != nodeID {
				return fmt.Errorf("server is %s, want %s", id, nodeID)
			}
			res.PeerID = id.String()
			return nil
		}}
	switch *certMode {
	case "pod":
		b, err := os.ReadFile(credBundle)
		if err == nil {
			var c *tls.Certificate
			if c, err = tlsconfig.ParseCredentialBundle(b); err == nil {
				cfg.Certificates = []tls.Certificate{*c}
			}
		}
		if err != nil {
			res.Err = err.Error()
			return res
		}
	case "selfsigned":
		c, err := selfSigned()
		if err != nil {
			res.Err = err.Error()
			return res
		}
		cfg.Certificates = []tls.Certificate{*c}
	case "none":
	}
	tc, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", *addr, cfg)
	if err != nil {
		res.Handshake = err.Error()
		return res
	}
	defer tc.Close()
	// TLS 1.3: the server's verdict on the client certificate arrives with
	// its first frames.
	_ = tc.SetDeadline(time.Now().Add(15 * time.Second))
	cc, err := (&http2.Transport{}).NewClientConn(tc)
	if err == nil {
		err = cc.Ping(context.Background())
	}
	if err != nil {
		res.Handshake = err.Error()
		return res
	}
	res.Handshake = "ok"

	authority := fmt.Sprintf("%s:%d", *podUID, *port)
	pr, pw := io.Pipe()
	req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Host: authority}, Host: authority,
		Header: http.Header{"User-Agent": {""}}, Body: pr, ContentLength: -1, Proto: "HTTP/2.0", ProtoMajor: 2}
	req.Header.Set("boxe-sandbox-namespace", *ns)
	req.Header.Set("boxe-sandbox-name", *name)
	req.Header.Set("boxe-sandbox-uid", *sbxUID)
	resp, err := cc.RoundTrip(req)
	if err != nil {
		res.Err = err.Error()
		return res
	}
	defer resp.Body.Close()
	res.Status, res.Reason, res.DeliveryID = resp.StatusCode, resp.Header.Get("boxe-deny-reason"), resp.Header.Get("boxe-delivery-id")
	if resp.StatusCode != http.StatusOK {
		_ = pw.Close()
		return res
	}
	go func() {
		_, _ = io.WriteString(pw, strings.NewReplacer(`\r`, "\r", `\n`, "\n").Replace(*send))
		_ = pw.Close()
	}()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	res.Body = string(b)
	if err != nil && !errors.Is(err, io.EOF) {
		res.BodyErr = err.Error()
	}
	return res
}
