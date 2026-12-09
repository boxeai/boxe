// Command boxe-forwarder is the in-Guest native sidecar that redirects a
// Sandbox's outbound TCP and DNS traffic over TLS 1.3 + HTTP/2 to boxe-egress.
//
// It is NOT a security boundary: the Guest is assumed hostile with root inside
// the microVM, and Cilium's boxe-fence NetworkPolicy restricts the pod to TCP
// 8443 to boxe-egress only. boxe-forwarder gives unmodified Guest programs
// transparent egress and DNS without per-application proxy configuration.
//
// Subcommands:
//
//	boxe-forwarder run      install VM-local nftables (inet boxe_guest),
//	                        listen for redirected TCP and DNS, and serve
//	                        /readyz on 127.0.0.1:15021.
//	boxe-forwarder ready    exec probe: exits 0 when /readyz returns 200.
//	boxe-forwarder version  print the binary version.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/boxeai/boxe/internal/version"
)

func main() {
	level := slog.LevelInfo
	if os.Getenv("BOXE_LOG_DEBUG") != "" {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(log)

	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "run":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := runCmd(ctx, os.Args[2:], log); err != nil {
			log.Error("boxe-forwarder failed", "err", err)
			os.Exit(1)
		}
	case "ready":
		if err := readyCmd(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "version":
		fmt.Println(version.Version)
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: boxe-forwarder run|ready|version [flags]")
	os.Exit(2)
}

func runCmd(ctx context.Context, args []string, log *slog.Logger) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	defaultTD := os.Getenv("BOXE_TRUST_DOMAIN")
	if defaultTD == "" {
		defaultTD = "boxe.local"
	}
	egressAddr := fs.String("egress-addr", os.Getenv("BOXE_EGRESS_ADDR"), "boxe-egress address (host:port, default $BOXE_EGRESS_ADDR)")
	trustDomain := fs.String("trust-domain", defaultTD, "SPIFFE trust domain")
	installNS := fs.String("namespace", "boxe-system", "install namespace of boxe-egress")
	tokenFile := fs.String("token-file", "/var/run/boxe-forwarder/token", "projected serviceAccountToken file (audience boxe-egress)")
	caFile := fs.String("ca-file", "/var/run/boxe-forwarder/ca.pem", "component identity CA trust bundle")
	tcpListen := fs.String("tcp-listen", ":15001", "local TCP redirect listen address")
	dnsListen := fs.String("dns-listen", ":15053", "local DNS (UDP+TCP) redirect listen address")
	healthListen := fs.String("health-listen", "127.0.0.1:15021", "loopback HTTP /readyz listen address")
	noNFT := fs.Bool("no-nft", false, "do not install nftables rules (for tests)")
	_ = fs.Parse(args)

	if *egressAddr == "" {
		return errors.New("--egress-addr (or BOXE_EGRESS_ADDR) is required")
	}
	f, err := New(Config{
		EgressAddr:   *egressAddr,
		TrustDomain:  *trustDomain,
		InstallNS:    *installNS,
		TokenFile:    *tokenFile,
		CAFile:       *caFile,
		TCPListen:    *tcpListen,
		DNSListen:    *dnsListen,
		HealthListen: *healthListen,
		NoNFT:        *noNFT,
		Log:          log,
	})
	if err != nil {
		return err
	}
	return f.Run(ctx)
}

func readyCmd(args []string) error {
	fs := flag.NewFlagSet("ready", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:15021", "forwarder health address")
	timeout := fs.Duration("timeout", 2*time.Second, "probe timeout")
	_ = fs.Parse(args)

	return probeReady(*addr, *timeout)
}

func probeReady(addr string, timeout time.Duration) error {
	c := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext: (&net.Dialer{Timeout: timeout}).DialContext,
		},
	}
	resp, err := c.Get("http://" + addr + "/readyz")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("readyz returned status %d", resp.StatusCode)
	}
	return nil
}
