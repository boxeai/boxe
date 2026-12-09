package sandboxcli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/tools/remotecommand"
	"k8s.io/streaming/pkg/httpstream"
)

// Conn is how to reach the cluster: the user's own kubeconfig, found by
// client-go's usual rules ($KUBECONFIG, then ~/.kube/config, or in-cluster),
// with --kubeconfig and --context overriding.
type Conn struct {
	Kubeconfig string
	Context    string
}

// Clients are the clients the cluster-facing boxectl commands use, all
// authenticated as the user. Nothing in them impersonates anyone.
type Clients struct {
	Kube    kubernetes.Interface
	Dynamic dynamic.Interface
	Exec    Executor
	Logs    LogStreamer
	// Namespace is the kubeconfig context's namespace ("default" when it
	// names none), used when -n is not given.
	Namespace string
}

// LogStreamer opens a pod container's log stream through the Kubernetes API
// (pods/log).
type LogStreamer interface {
	StreamLogs(ctx context.Context, namespace, pod string, opts *corev1.PodLogOptions) (io.ReadCloser, error)
}

func (c *Clients) logs() LogStreamer {
	if c.Logs != nil {
		return c.Logs
	}
	return &kubeLogs{kube: c.Kube}
}

// Factory builds the clients. Only the sandbox commands call it, and only
// after their flags parse.
type Factory func(Conn) (*Clients, error)

// Streams are an exec's standard streams.
type Streams struct {
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	TTY            bool
	// Size reports terminal sizes while a TTY session runs; nil for none.
	Size remotecommand.TerminalSizeQueue
}

// Executor runs a command in a pod's container through the Kubernetes API
// (pods/exec).
type Executor interface {
	Exec(ctx context.Context, namespace, pod, container string, command []string, s Streams) error
}

// RestConfig loads the user's kubeconfig as client-go's tools do.
func RestConfig(c Conn) (*rest.Config, string, error) {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	if c.Kubeconfig != "" {
		rules.ExplicitPath = c.Kubeconfig
	}
	overrides := &clientcmd.ConfigOverrides{CurrentContext: c.Context}
	cc := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, overrides)
	cfg, err := cc.ClientConfig()
	if err != nil {
		return nil, "", fmt.Errorf("kubeconfig: %w", err)
	}
	ns, _, err := cc.Namespace()
	if err != nil {
		return nil, "", fmt.Errorf("kubeconfig: %w", err)
	}
	return cfg, ns, nil
}

// KubeClients is the Factory boxectl uses.
func KubeClients(c Conn) (*Clients, error) {
	cfg, ns, err := RestConfig(c)
	if err != nil {
		return nil, err
	}
	// DECISION: boxectl never impersonates. A kubeconfig that asks for
	// impersonation is refused rather than followed, so the creator stamp
	// and the audit log name the person running boxectl
	// (docs/dev/design-decisions.md, "`boxectl` is the front door, on the
	// user's own credentials").
	if cfg.Impersonate.UserName != "" || cfg.Impersonate.UID != "" || len(cfg.Impersonate.Groups) > 0 || len(cfg.Impersonate.Extra) > 0 {
		return nil, errors.New("kubeconfig: the context impersonates another user; boxectl acts only as you")
	}
	cfg.UserAgent = "boxectl"
	kube, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	dyn, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	return &Clients{Kube: kube, Dynamic: dyn, Exec: &kubeExec{cfg: cfg, kube: kube}, Logs: &kubeLogs{kube: kube}, Namespace: ns}, nil
}

type kubeLogs struct {
	kube kubernetes.Interface
}

func (l *kubeLogs) StreamLogs(ctx context.Context, namespace, pod string, opts *corev1.PodLogOptions) (io.ReadCloser, error) {
	return l.kube.CoreV1().Pods(namespace).GetLogs(pod, opts).Stream(ctx)
}

type kubeExec struct {
	cfg  *rest.Config
	kube kubernetes.Interface
}

func (e *kubeExec) Exec(ctx context.Context, namespace, pod, container string, command []string, s Streams) error {
	req := e.kube.CoreV1().RESTClient().Post().Resource("pods").Namespace(namespace).Name(pod).SubResource("exec").
		VersionedParams(&corev1.PodExecOptions{
			Container: container, Command: command,
			Stdin: s.Stdin != nil, Stdout: s.Stdout != nil, Stderr: s.Stderr != nil && !s.TTY, TTY: s.TTY,
		}, scheme.ParameterCodec)
	// As kubectl exec: WebSockets first, SPDY when the server cannot upgrade.
	ws, err := remotecommand.NewWebSocketExecutor(e.cfg, "GET", req.URL().String())
	if err != nil {
		return err
	}
	spdy, err := remotecommand.NewSPDYExecutor(e.cfg, http.MethodPost, req.URL())
	if err != nil {
		return err
	}
	exec, err := remotecommand.NewFallbackExecutor(ws, spdy, fallBackToSPDY)
	if err != nil {
		return err
	}
	opts := remotecommand.StreamOptions{Stdin: s.Stdin, Stdout: s.Stdout, Tty: s.TTY, TerminalSizeQueue: s.Size}
	if !s.TTY {
		opts.Stderr = s.Stderr
	}
	return exec.StreamWithContext(ctx, opts)
}

// fallBackToSPDY says whether a WebSocket exec failure means the server
// cannot upgrade, so SPDY is tried. client-go builds its upgrade errors with
// k8s.io/streaming's types, which apimachinery's deprecated copy of the
// package does not recognise.
func fallBackToSPDY(err error) bool {
	return httpstream.IsUpgradeFailure(err) || httpstream.IsHTTPSProxyError(err)
}
