// Package terminator implements boxe-runner's per-VM host-side egress and DNS
// channel terminator. It opens listening sockets inside each VM's fenced host
// netns (10.200.0.1:8443 and :53) and forwards Guest CONNECT and DNS requests
// from boxe-runner's pod network over component mTLS (boxe-runner-id) +
// kubelet-projected node-bound ServiceAccount token to boxe-egress:8443.
package terminator

import (
	"crypto/tls"
	"log/slog"
)

// Runner-asserted channel identity headers stamped by the Terminator on every
// CONNECT and POST /dns-query stream to boxe-egress:8443. Any X-Boxe-* or
// Authorization / Proxy-Authorization header sent by the Guest is stripped.
const (
	HeaderRunnerNamespace   = "X-Boxe-Runner-Namespace"
	HeaderRunnerSandbox     = "X-Boxe-Runner-Sandbox"
	HeaderRunnerSandboxUID  = "X-Boxe-Runner-Sandbox-UID"
	HeaderRunnerPodUID      = "X-Boxe-Runner-Pod-UID"
	HeaderRunnerInstanceUID = "X-Boxe-Runner-Instance-UID"
)

// ChannelIdentity identifies the single Sandbox VM bound to a Terminator.
type ChannelIdentity struct {
	Namespace   string
	SandboxName string
	SandboxUID  string
	PodUID      string
	InstanceUID string
}

// TokenSource returns the current kubelet-projected node-bound ServiceAccount
// token (audience: boxe-egress) for boxe-runner.
type TokenSource func() (string, error)

// Options configures one per-VM Terminator.
type Options struct {
	NetNSPath  string // host netns path; if empty, ListenAddr is bound in current netns (for tests)
	ListenAddr string // default "10.200.0.1:8443"
	DNSAddr    string // optional UDP DNS listener inside netns (default "10.200.0.1:53")
	EgressAddr string // boxe-egress:8443 address reachable from runner pod network
	EgressTLS  *tls.Config
	Token      TokenSource
	Identity   ChannelIdentity
	Log        *slog.Logger
}
