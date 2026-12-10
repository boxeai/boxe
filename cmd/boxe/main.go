// Command boxe is the multi-command server binary for every boxe cluster
// component and the in-Guest forwarder sidecar:
//
//	boxe anchor [ready | flags]    zero-privilege Anchor Pod log/readiness/shutdown shim
//	boxe ca-publish [flags]        publish CA roots and Guest trust ClusterTrustBundles
//	boxe certminter [flags]        serve delta SDS MITM leaf certificates to Envoy
//	boxe controller [flags]        reconcile Sandboxes, SandboxClasses, EgressPolicy status, and NetworkPolicy fences
//	boxe credprovider-aws [flags]  AWS STS Credential Provider (aws.boxe.ai)
//	boxe credprovider-k8s [flags]  Kubernetes Secrets Credential Provider (k8s.boxe.ai)
//	boxe extproc [flags]           Egress Gateway front-end, DNS relay, ext_proc, and LDS
//	boxe forwarder [ready | flags] in-Guest transparent TCP/DNS forwarder sidecar
//	boxe guest-agent [flags]       in-Guest AF_VSOCK workload supervisor (runs inside Firecracker VM)
//	boxe guest-exec [flags] -- cmd execute a command in the Sandbox Guest via guest.sock
//	boxe identity [init | keys ... | flags]
//	                               Sandbox Token identity service, OIDC issuer, key pool init and rotation
//	boxe runner [flags]            sandbox-node Firecracker VM runner DaemonSet
//	boxe version                   print the binary version
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/boxeai/boxe/internal/version"
)

const usageText = `usage: boxe <command> [flags]

commands:
  anchor             run the Anchor Pod log/readiness/shutdown shim (or 'anchor ready')
  ca-publish         publish CA roots and Guest trust ClusterTrustBundles
  certminter         serve delta SDS MITM leaf certificates to Envoy
  controller         reconcile Sandboxes, SandboxClasses, EgressPolicy status, and fences
  credprovider-aws   serve AWS STS credentials (aws.boxe.ai)
  credprovider-k8s   serve Kubernetes Secret credentials (k8s.boxe.ai)
  extproc            serve the Egress Gateway front-end, DNS relay, ext_proc, and LDS
  forwarder          run the in-Guest TCP/DNS forwarder (or 'forwarder ready' to probe)
  guest-agent        run the in-Guest AF_VSOCK workload supervisor (inside Firecracker VM)
  guest-exec         execute a command in the Sandbox Guest via guest.sock
  identity           serve Sandbox Tokens and OIDC issuer (or 'identity init' / 'identity keys')
  runner             run the sandbox-node Firecracker VM runner DaemonSet
  version            print the binary version
`

type usageError string

func (e usageError) Error() string { return string(e) }

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := runMain(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func runMain(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, usageText)
		return 2
	}
	cmd, rest := args[0], args[1:]
	if cmd == "version" {
		_, _ = fmt.Fprintln(stdout, version.Version)
		return 0
	}

	var (
		err error
		log *slog.Logger
	)
	switch cmd {
	case "anchor":
		if len(rest) > 0 && rest[0] == "ready" {
			if err := runAnchorReady(ctx, rest[1:]); err != nil {
				_, _ = fmt.Fprintln(stderr, err)
				return 1
			}
			return 0
		}
		log = jsonLogger(stderr, slog.LevelInfo)
		err = runAnchor(ctx, rest, stdout, log)
	case "ca-publish":
		log = jsonLogger(stdout, slog.LevelInfo)
		err = runCAPublish(ctx, rest, log)
	case "certminter":
		log = jsonLogger(stderr, slog.LevelInfo)
		err = runCertminter(ctx, rest, log)
	case "controller":
		log = jsonLogger(stderr, slog.LevelInfo)
		err = runController(ctx, rest, log)
	case "credprovider-aws":
		log = jsonLogger(stdout, slog.LevelInfo)
		err = runCredproviderAWS(ctx, rest, log)
	case "credprovider-k8s":
		log = jsonLogger(stdout, slog.LevelInfo)
		err = runCredproviderK8s(ctx, rest, log)
	case "extproc":
		log = jsonLogger(stderr, debugLogLevel())
		err = runExtproc(ctx, rest, log)
	case "forwarder":
		if len(rest) > 0 && rest[0] == "ready" {
			if err := runForwarderReady(rest[1:]); err != nil {
				_, _ = fmt.Fprintln(stderr, err)
				return 1
			}
			return 0
		}
		log = jsonLogger(stderr, debugLogLevel())
		err = runForwarder(ctx, rest, log)
	case "guest-agent":
		log = jsonLogger(stderr, slog.LevelInfo)
		err = runGuestAgent(ctx, rest, log)
	case "guest-exec":
		err = runGuestExec(ctx, rest, os.Stdin, stdout, stderr)
	case "identity":
		log = jsonLogger(stdout, slog.LevelInfo)
		err = runIdentity(ctx, rest, log)
	case "runner":
		log = jsonLogger(stdout, slog.LevelInfo)
		err = runRunner(ctx, rest, log)
	default:
		_, _ = io.WriteString(stderr, usageText)
		return 2
	}

	if err != nil {
		var ue usageError
		if errors.As(err, &ue) {
			_, _ = io.WriteString(stderr, string(ue))
			return 2
		}
		var ec exitCodeError
		if errors.As(err, &ec) {
			return ec.code
		}
		if log != nil {
			log.Error("boxe "+cmd+" failed", "command", cmd, "err", err)
		} else {
			_, _ = fmt.Fprintln(stderr, err)
		}
		return 1
	}
	return 0
}

func jsonLogger(w io.Writer, level slog.Level) *slog.Logger {
	log := slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level}))
	slog.SetDefault(log)
	return log
}

func debugLogLevel() slog.Level {
	if os.Getenv("BOXE_LOG_DEBUG") != "" {
		return slog.LevelDebug
	}
	return slog.LevelInfo
}
