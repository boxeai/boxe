// Command probe is the Caller of the CA rotation e2e test
// (test/e2e/carotation_s2s_test.go). It runs in a pod with a component
// certificate and the published component, token issuer and ingress serving
// bundles mounted, and prints one JSON line per command:
//
//	probe serve    block until terminated, so the test can exec into the pod
//	probe count    the certificates in a PEM file (a mounted bundle)
//	probe leaf     the Authority Key ID of the pod's component certificate
//	probe mint     MintSandboxToken on boxe-identity over mTLS with the
//	               pod's component certificate: the gRPC code and reason,
//	               so the test tells a refused handshake (Unavailable) from
//	               an authenticated Caller that is not a minter
//	               (PermissionDenied). The token, if any, is never printed.
//	probe tls      a TLS handshake to --addr as --server-name, verified
//	               against --ca; with --path, then one HTTP/1.1 GET. It
//	               reports the presented leaf's Authority Key ID either way.
//	probe forged   the same handshake against a server on the loopback
//	               that presents the certificate and key read from stdin
//	               (PEM), so the test can show what the published bundle
//	               makes of a leaf it signed with a root of its choosing.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	identityv1 "github.com/boxeai/boxe/api/proto/boxe/identity/v1"
	"github.com/boxeai/boxe/internal/spiffeid"
	"github.com/boxeai/boxe/internal/tlsconfig"
)

type result struct {
	OK       bool   `json:"ok"`
	Err      string `json:"err,omitempty"`
	Roots    int    `json:"roots,omitempty"`
	AKI      string `json:"aki,omitempty"`
	Verified bool   `json:"verified"`
	Status   int    `json:"status,omitempty"`
	Code     string `json:"code,omitempty"`
	Reason   string `json:"reason,omitempty"`
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: probe serve|count|leaf|mint|tls|forged [flags]")
		os.Exit(2)
	}
	var r result
	args := os.Args[2:]
	switch os.Args[1] {
	case "serve":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		<-ctx.Done()
		return
	case "count":
		fs := flag.NewFlagSet("count", flag.ExitOnError)
		file := fs.String("file", "", "PEM file")
		_ = fs.Parse(args)
		r = count(*file)
	case "leaf":
		fs := flag.NewFlagSet("leaf", flag.ExitOnError)
		file := fs.String("file", "/var/run/boxe-id/credentialbundle.pem", "credential bundle")
		_ = fs.Parse(args)
		r = leaf(*file)
	case "mint":
		r = mint(args)
	case "tls":
		fs := flag.NewFlagSet("tls", flag.ExitOnError)
		addr := fs.String("addr", "", "host:port")
		name := fs.String("server-name", "", "TLS server name, verified against the leaf")
		ca := fs.String("ca", "", "trust bundle (PEM)")
		path := fs.String("path", "", "if set, GET this path after the handshake")
		_ = fs.Parse(args)
		r = dial(*addr, *name, *ca, *path)
	case "forged":
		fs := flag.NewFlagSet("forged", flag.ExitOnError)
		name := fs.String("server-name", "", "TLS server name")
		ca := fs.String("ca", "", "trust bundle (PEM)")
		_ = fs.Parse(args)
		r = forged(*name, *ca)
	default:
		os.Exit(2)
	}
	_ = json.NewEncoder(os.Stdout).Encode(r)
}

func count(file string) result {
	b, err := os.ReadFile(file)
	if err != nil {
		return result{Err: err.Error()}
	}
	n := 0
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		if blk.Type == "CERTIFICATE" {
			n++
		}
	}
	return result{OK: true, Roots: n}
}

func leaf(file string) result {
	b, err := os.ReadFile(file)
	if err != nil {
		return result{Err: err.Error()}
	}
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			return result{Err: "no certificate in " + file}
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return result{Err: err.Error()}
		}
		return result{OK: true, AKI: hex.EncodeToString(c.AuthorityKeyId)}
	}
}

func mint(args []string) result {
	fs := flag.NewFlagSet("mint", flag.ExitOnError)
	addr := fs.String("addr", "boxe-identity.boxe-system.svc:9443", "identity service address")
	cred := fs.String("credential-bundle", "/var/run/boxe-id/credentialbundle.pem", "component credential bundle")
	trust := fs.String("trust-bundle", "/var/run/boxe-id/ca.pem", "component trust bundle")
	td := fs.String("trust-domain", "boxe.local", "trust domain")
	namespace := fs.String("namespace", "", "")
	name := fs.String("sandbox-name", "", "")
	uid := fs.String("sandbox-uid", "", "")
	_ = fs.Parse(args)

	src, err := tlsconfig.NewSource(*cred, *trust)
	if err != nil {
		return result{Err: err.Error()}
	}
	serverID := spiffeid.MustComponent(*td, "boxe-system", "boxe-identity")
	conn, err := grpc.NewClient(*addr, grpc.WithTransportCredentials(credentials.NewTLS(src.ClientConfig(tlsconfig.AuthorizeIDs(serverID)))))
	if err != nil {
		return result{Err: err.Error()}
	}
	defer func() { _ = conn.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_, err = identityv1.NewIdentityServiceClient(conn).MintSandboxToken(ctx, &identityv1.MintSandboxTokenRequest{
		Namespace: *namespace, SandboxName: *name, SandboxUid: *uid, Audience: "sts.amazonaws.com", ExpirationSeconds: 900,
	})
	st := status.Convert(err)
	r := result{OK: err == nil, Code: st.Code().String()}
	if err != nil {
		r.Err = st.Message()
		for _, d := range st.Details() {
			if info, ok := d.(*errdetails.ErrorInfo); ok {
				r.Reason = info.Reason
			}
		}
	}
	return r
}

// dial makes one handshake, verifying the leaf against the bundle as any
// TLS client does, and records the leaf's Authority Key ID first, so a
// refused leaf is still identified.
func dial(addr, serverName, caFile, path string) result {
	roots, err := loadRoots(caFile)
	if err != nil {
		return result{Err: err.Error()}
	}
	var r result
	cfg := &tls.Config{
		ServerName: serverName,
		MinVersion: tls.VersionTLS12,
		// Verified in VerifyConnection, exactly as the standard check, after
		// the leaf is recorded.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("no peer certificate")
			}
			l := cs.PeerCertificates[0]
			r.AKI = hex.EncodeToString(l.AuthorityKeyId)
			inter := x509.NewCertPool()
			for _, c := range cs.PeerCertificates[1:] {
				inter.AddCert(c)
			}
			_, err := l.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, DNSName: serverName})
			return err
		},
	}
	d := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", addr, cfg)
	if err != nil {
		r.Err = err.Error()
		return r
	}
	defer func() { _ = conn.Close() }()
	r.Verified = true
	if path == "" {
		r.OK = true
		return r
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", path, serverName); err != nil {
		r.Err = err.Error()
		return r
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		r.Err = err.Error()
		return r
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	r.Status = resp.StatusCode
	r.OK = resp.StatusCode == http.StatusOK
	return r
}

func forged(serverName, caFile string) result {
	in, err := io.ReadAll(os.Stdin)
	if err != nil {
		return result{Err: err.Error()}
	}
	cert, err := tls.X509KeyPair(in, in)
	if err != nil {
		return result{Err: "stdin: " + err.Error()}
	}
	lis, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		return result{Err: err.Error()}
	}
	defer func() { _ = lis.Close() }()
	go func() {
		for {
			c, err := lis.Accept()
			if err != nil {
				return
			}
			go func() {
				_ = c.(*tls.Conn).Handshake()
				_ = c.Close()
			}()
		}
	}()
	return dial(lis.Addr().String(), serverName, caFile, "")
}

func loadRoots(file string) (*x509.CertPool, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("no certificates in %s", file)
	}
	return roots, nil
}
