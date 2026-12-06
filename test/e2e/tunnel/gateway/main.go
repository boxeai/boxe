// Command gateway is the test egress gateway for the Tunnel's end-to-end
// tests (test/e2e/tunnel_test.go and the node suite): internal/tunnel/tunneltest's
// Gateway on the cluster. It serves the CONNECT side of
// docs/dev/contracts/tunnel-to-gateway.md on -listen with its own component
// certificate, requires a Sandbox Certificate that passes sandboxcert.Verify
// against the Sandbox identity trust bundle, and logs every CONNECT it
// receives as one JSON line ("msg":"connect"). It answers each accepted
// CONNECT with "SPIKE origdst=<authority>" (what
// hack/enforce-spike/guest_test.py expects), or per the special ports of
// tunneltest (echo, half-close, reset, 403, 503, silence).
//
// Test only: it dials nothing, so a Guest reaches no real destination
// through it.
package main

import (
	"flag"
	"log/slog"
	"net"
	"os"

	"github.com/samueltorres/boxe/internal/tlsconfig"
	"github.com/samueltorres/boxe/internal/tunnel/tunneltest"
)

func main() {
	listen := flag.String("listen", ":8443", "listen address")
	td := flag.String("trust-domain", "boxe.local", "trust domain")
	cred := flag.String("credential-bundle", "/var/run/boxe-id/credentialbundle.pem", "podCertificate credential bundle")
	trust := flag.String("trust-bundle", "/var/run/boxe-id/ca.pem", "component trust bundle")
	sbx := flag.String("sandbox-trust-bundle", "/var/run/boxe-id/sandbox-ca.pem", "Sandbox identity trust bundle")
	flag.Parse()
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	src, err := tlsconfig.NewSource(*cred, *trust)
	if err != nil {
		log.Error("component certificate", "err", err)
		os.Exit(1)
	}
	bundle, err := tlsconfig.NewBundle(*sbx, tlsconfig.DefaultRefreshInterval)
	if err != nil {
		log.Error("sandbox trust bundle", "err", err)
		os.Exit(1)
	}
	id, _ := src.ID()
	gw := &tunneltest.Gateway{
		TrustDomain:  *td,
		SandboxRoots: bundle.Roots,
		Certificate:  src.Certificate,
		OnRecord:     func(r tunneltest.Record) { log.Info("connect", "record", r) },
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Error("listen", "err", err)
		os.Exit(1)
	}
	log.Info("test gateway serving", "listen", *listen, "id", id.String())
	// Serve returns only when accepting fails.
	err = gw.Serve(ln)
	log.Error("serve", "err", err)
	os.Exit(1)
}
