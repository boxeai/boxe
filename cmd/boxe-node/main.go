// Command boxe-node is the node agent: it confines Sandboxes on its node and
// runs their Tunnels and DNS relays. It watches the pods on its node and
// their Sandboxes, resolves each Sandbox's host-side interface and programs
// the confinement rule set (P1.6); it watches EgressPolicies and runs each
// Sandbox's DNS relay against its effective policy (P1.8).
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
	tableCheck       time.Duration
	standin          bool
	instance         string
	dnsUpstreams     string
	dnsResolvConf    string
	dnsTimeout       time.Duration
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
	flag.DurationVar(&o.tableCheck, "table-check", 2*time.Second, "how often the rule set is checked for deletion or damage between reconciles (0: only at reconciles)")
	flag.BoolVar(&o.standin, "standin-listeners", false, "TEST ONLY: open stand-in Tunnel listeners that report each connection's original destination")
	flag.StringVar(&o.instance, "instance", getenv("POD_NAME"), "this pod's name, for decision events (default $POD_NAME)")
	flag.StringVar(&o.dnsUpstreams, "dns-upstreams", "", "comma-separated IPv4[:PORT] resolvers the DNS relay forwards covered names to (default: the nameservers of -dns-resolv-conf)")
	flag.StringVar(&o.dnsResolvConf, "dns-resolv-conf", "/etc/resolv.conf", "resolv.conf to take the DNS relay's upstreams from when -dns-upstreams is empty")
	flag.DurationVar(&o.dnsTimeout, "dns-upstream-timeout", 2*time.Second, "timeout of each upstream DNS attempt")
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
