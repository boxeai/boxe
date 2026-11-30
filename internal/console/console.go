package console

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	authzv1 "k8s.io/api/authorization/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/metadata"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/samueltorres/boxe/internal/console/ui"
	"github.com/samueltorres/boxe/internal/sandboxcli"
)

// Env is what boxectl console runs with.
type Env struct {
	Stdout, Stderr io.Writer
	Version        string
	// Open opens a URL in the user's browser; nil uses the platform's
	// opener.
	Open func(url string) error
}

type namespaces []string

func (n *namespaces) String() string { return strings.Join(*n, ",") }
func (n *namespaces) Set(v string) error {
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			*n = append(*n, s)
		}
	}
	return nil
}

const usage = `Usage: boxectl console [--kubeconfig <file>] [--context <name>] [-n <namespace>]... [--address 127.0.0.1:0] [--no-browser]

Starts a local web UI for boxe on your own kubeconfig (ADR 0007): Sandboxes,
SandboxClasses, Egress and Ingress Policies, credentials and each Sandbox's
decision events. It acts only as you, listens only on loopback, and stops
with Ctrl-C.

`

// Run runs boxectl console with args and returns its exit code.
func Run(args []string, env Env) int {
	fs := flag.NewFlagSet("console", flag.ContinueOnError)
	fs.SetOutput(env.Stderr)
	fs.Usage = func() { fmt.Fprint(env.Stderr, usage); fs.PrintDefaults() }
	kubeconfig := fs.String("kubeconfig", "", "path to the kubeconfig (default: client-go's rules)")
	kctx := fs.String("context", "", "kubeconfig context")
	addr := fs.String("address", "127.0.0.1:0", "loopback address to listen on")
	noBrowser := fs.Bool("no-browser", false, "print the URL without opening a browser")
	var ns namespaces
	fs.Var(&ns, "n", "namespace to show (repeatable; default: all you can list, else the context's)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(env.Stderr, "boxectl console: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	ln, err := listenLoopback(*addr)
	if err != nil {
		fmt.Fprintf(env.Stderr, "boxectl console: %v\n", err)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := serve(ctx, ln, sandboxcli.Conn{Kubeconfig: *kubeconfig, Context: *kctx}, ns, !*noBrowser, env); err != nil {
		fmt.Fprintf(env.Stderr, "boxectl console: %v\n", err)
		return 1
	}
	return 0
}

// listenLoopback listens on addr, which must be a loopback address: the
// server holds the user's credentials and is for this machine only.
func listenLoopback(addr string) (net.Listener, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("--address %q: %v", addr, err)
	}
	if host == "localhost" {
		host = "127.0.0.1"
		addr = strings.Replace(addr, "localhost", host, 1)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return nil, fmt.Errorf("--address %q is not a loopback address: the console holds your credentials and listens only on this machine", addr)
	}
	return net.Listen("tcp", addr)
}

func serve(ctx context.Context, ln net.Listener, conn sandboxcli.Conn, ns []string, browse bool, env Env) error {
	defer ln.Close()
	clients, err := sandboxcli.KubeClients(conn)
	if err != nil {
		return err
	}
	cfg, _, err := sandboxcli.RestConfig(conn)
	if err != nil {
		return err
	}
	cfg.UserAgent = "boxectl-console"
	meta, err := metadata.NewForConfig(cfg)
	if err != nil {
		return err
	}
	ctxName := conn.Context
	if ctxName == "" {
		rules := clientcmd.NewDefaultClientConfigLoadingRules()
		if conn.Kubeconfig != "" {
			rules.ExplicitPath = conn.Kubeconfig
		}
		if raw, err := rules.Load(); err == nil {
			ctxName = raw.CurrentContext
		}
	}
	if len(ns) == 0 && !mayListEverywhere(ctx, clients) {
		ns = []string{clients.Namespace}
		fmt.Fprintf(env.Stderr, "You cannot list Sandboxes in every namespace; showing %s (pass -n to choose).\n", clients.Namespace)
	}

	cache := NewCache(clients.Dynamic, clients.Kube, meta, ns)
	events := NewEvents()
	fmt.Fprintln(env.Stderr, "Reading the cluster…")
	go cache.Start(ctx, 15*time.Second)
	go events.Follow(ctx, clients.Kube)
	waitCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	for !allSynced(cache) && waitCtx.Err() == nil {
		time.Sleep(100 * time.Millisecond)
	}
	cancel()

	api := &API{Clients: clients, Cache: cache, Events: events, Site: sandboxcli.ReadSite(ctx, clients),
		Context: ctxName, Server: cfg.Host, Version: env.Version}
	token, err := newToken()
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: newHandler(token, ln.Addr(), api, ui.Files()), ReadHeaderTimeout: 10 * time.Second}
	url := fmt.Sprintf("http://%s/?t=%s", ln.Addr(), token)
	fmt.Fprintf(env.Stdout, "boxe console on %s (context %s)\n\n  %s\n\nIt acts as you. Press Ctrl-C to stop.\n", ln.Addr(), ctxName, url)
	if browse {
		open := env.Open
		if open == nil {
			open = openBrowser
		}
		if err := open(url); err != nil {
			fmt.Fprintf(env.Stderr, "Could not open a browser (%v); open the link above.\n", err)
		}
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case <-ctx.Done():
		sctx, c := context.WithTimeout(context.Background(), 3*time.Second)
		defer c()
		_ = srv.Shutdown(sctx)
		return nil
	case err := <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func allSynced(c *Cache) bool {
	for _, r := range c.all {
		if !r.synced() && r.lastErr() == "" {
			return false
		}
	}
	return true
}

// newHandler is the whole server: the guard, then the API under /api/ and
// the page everywhere else.
func newHandler(token string, addr net.Addr, api *API, page fs.FS) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/api/", api.Handler())
	mux.Handle("/", spa(page))
	return newGuard(token, addr, mux)
}

func mayListEverywhere(ctx context.Context, c *sandboxcli.Clients) bool {
	rev, err := c.Kube.AuthorizationV1().SelfSubjectAccessReviews().Create(ctx, &authzv1.SelfSubjectAccessReview{
		Spec: authzv1.SelfSubjectAccessReviewSpec{ResourceAttributes: &authzv1.ResourceAttributes{
			Verb: "list", Group: sandboxcli.BoxeSandboxGVR.Group, Resource: sandboxcli.BoxeSandboxGVR.Resource}},
	}, metav1.CreateOptions{})
	return err == nil && rev.Status.Allowed
}

func openBrowser(url string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	return cmd.Start()
}
