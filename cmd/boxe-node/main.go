// Command boxe-node is the node agent: it confines Sandboxes on its node and
// runs their Tunnels and DNS relays. This package is discovery and nftables
// (P1.6): it watches the pods on its node and their Sandboxes, resolves each
// Sandbox's host-side interface, and programs the confinement rule set.
package main

import (
	"flag"
	"strings"
	"time"
)

type options struct {
	nodeName         string
	trustDomain      string
	exemptNamespaces string
	nodeInterfaces   string
	portRange        string
	criEndpoint      string
	kubeconfig       string
	resync           time.Duration
	healthTimeout    time.Duration
	standin          bool
}

func parseFlags(getenv func(string) string) options {
	var o options
	flag.StringVar(&o.nodeName, "node-name", getenv("NODE_NAME"), "this node's name (default $NODE_NAME)")
	flag.StringVar(&o.trustDomain, "trust-domain", "boxe.local", "install trust domain")
	flag.StringVar(&o.exemptNamespaces, "exempt-namespaces", "kube-system", "comma-separated namespaces whose non-Sandbox pods keep full connectivity")
	flag.StringVar(&o.nodeInterfaces, "node-interfaces", "", "comma-separated node uplink interfaces, in addition to those of the default routes")
	flag.StringVar(&o.portRange, "port-range", "20000-29999", "listener port range, two ports per Sandbox")
	flag.StringVar(&o.criEndpoint, "cri-endpoint", "unix:///run/containerd/containerd.sock", "CRI runtime socket")
	flag.StringVar(&o.kubeconfig, "kubeconfig", "", "kubeconfig (default: in-cluster)")
	flag.DurationVar(&o.resync, "resync", 30*time.Second, "full reconcile interval")
	flag.DurationVar(&o.healthTimeout, "health-timeout", 3*time.Second, "timeout of each node connectivity probe")
	flag.BoolVar(&o.standin, "standin-listeners", false, "TEST ONLY: open stand-in Tunnel and DNS listeners that report each connection's original destination")
	flag.Parse()
	return o
}

func splitList(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}
