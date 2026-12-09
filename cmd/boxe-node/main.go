// Command boxe-node is the node agent: it confines Sandboxes on its node and
// runs their Tunnels and DNS relays. It watches the pods on its node and
// their Sandboxes, resolves each Sandbox's host-side interface and programs
// the confinement rule set, keeping the node tainted
// boxe.dev/not-enforcing until the rule set is in place; it watches
// EgressPolicies and runs each Sandbox's DNS relay against its effective
// policy; and it runs each Sandbox's Tunnel, which holds the
// Sandbox's certificate from boxe-identity and carries every TCP connection
// to the egress gateway as an mTLS HTTP/2 CONNECT; each installed
// certificate is recorded as an Event for boxectl sandbox
// (internal/certrecord); a NetworkPolicy that selects a Sandbox pod on the
// node whose interface has tc or TCX programs behind boxe's head program
// gets a Warning Event (internal/nodeagent/netpolnotice.go). Ingress delivery
// listens on the node's address for the Ingress Gateway only and
// delivers each of its CONNECT streams to a named Sandbox's port, from a
// socket carrying the ingress-delivery mark.
package main

import (
	"flag"
	"strings"
	"time"

	"github.com/boxeai/boxe/internal/ciliumstatus"
	"github.com/boxeai/boxe/internal/freshness"
	"github.com/boxeai/boxe/internal/nodeagent"
	"github.com/boxeai/boxe/internal/policy"
)

type options struct {
	nodeName          string
	trustDomain       string
	exemptNamespaces  string
	nodeInterfaces    string
	portRange         string
	listenerAddress   string
	cilium            string
	ciliumSocket      string
	criEndpoint       string
	kubeconfig        string
	resync            time.Duration
	healthTimeout     time.Duration
	tableCheck        time.Duration
	tableOwner        string
	installNamespace  string
	identityService   string
	egressGateway     string
	egressGatewayID   string
	credentialBundle  string
	trustBundle       string
	sandboxBundle     string
	instance          string
	dnsUpstreams      string
	dnsResolvConf     string
	dnsTimeout        time.Duration
	metricsListen     string
	eventRate         float64
	eventBurst        int
	eventSummaryEvery time.Duration
	deliveryListen    string
	ingressGatewayID  string
	ingressDomain     string
	ingressAudience   string
	runtimeClasses    string
	// Fail-closed timings; the defaults are production's, a test
	// cluster shortens them.
	staleAfter       time.Duration
	heartbeatEvery   time.Duration
	heartbeatTimeout time.Duration
	narrowingWindow  time.Duration
	netpolCheck      time.Duration
}

func parseFlags(getenv func(string) string) options {
	var o options
	flag.StringVar(&o.nodeName, "node-name", getenv("NODE_NAME"), "this node's name (default $NODE_NAME)")
	flag.StringVar(&o.trustDomain, "trust-domain", "boxe.local", "install trust domain")
	flag.StringVar(&o.exemptNamespaces, "exempt-namespaces", "kube-system", "comma-separated namespaces whose non-Sandbox pods keep full connectivity")
	flag.StringVar(&o.nodeInterfaces, "node-interfaces", "", "comma-separated node uplink interfaces, in addition to those of the default routes")
	flag.StringVar(&o.portRange, "port-range", "20000-29999", "listener port range, two ports per Sandbox")
	flag.StringVar(&o.cilium, "cilium", "refuse",
		"what a node running Cilium gets: refuse (it stays tainted not-enforcing) or legacy-host-routing (it loses the taint while its cilium-agent reports legacy host routing)")
	flag.StringVar(&o.ciliumSocket, "cilium-socket", ciliumstatus.DefaultSocket, "cilium-agent's API socket, asked with -cilium=legacy-host-routing")
	flag.StringVar(&o.listenerAddress, "listener-address", getenv("HOST_IP"),
		"IPv4 address of the node that Sandboxes' connections and DNS are sent to, where the listeners accept them (default $HOST_IP; empty: the address of the interface each arrives on, which drops them where a pod's host-side interface has no address)")
	flag.StringVar(&o.criEndpoint, "cri-endpoint", "unix:///run/containerd/containerd.sock", "CRI runtime socket")
	flag.StringVar(&o.kubeconfig, "kubeconfig", "", "kubeconfig (default: in-cluster)")
	flag.DurationVar(&o.resync, "resync", 30*time.Second, "full reconcile interval")
	flag.DurationVar(&o.healthTimeout, "health-timeout", 3*time.Second, "timeout of each node connectivity probe")
	flag.DurationVar(&o.tableCheck, "table-check", 2*time.Second, "how often the rule set and the pod interfaces are checked between reconciles, besides the kernel's change events (0: only at reconciles and events)")
	flag.StringVar(&o.tableOwner, "table-owner", "auto", "own table inet boxe so that no other process can change it: auto (when the kernel supports it, 6.9+), require (stay tainted without it) or never")
	flag.StringVar(&o.installNamespace, "install-namespace", "boxe-system", "install namespace, part of every component's SPIFFE ID")
	flag.StringVar(&o.identityService, "identity-service", "boxe-identity.boxe-system.svc:9443", "identity service address (gRPC, mTLS)")
	flag.StringVar(&o.egressGateway, "egress-gateway", "boxe-egress.boxe-system.svc:8443", "egress gateway address the Tunnel sends CONNECTs to")
	flag.StringVar(&o.egressGatewayID, "egress-gateway-id", "", "SPIFFE ID the egress gateway's certificate must carry (default spiffe://<trust-domain>/ns/<install-namespace>/sa/boxe-egress; set only to point the Tunnel at a test gateway)")
	flag.StringVar(&o.credentialBundle, "credential-bundle", "/var/run/boxe-id/credentialbundle.pem", "this pod's podCertificate credential bundle (component certificate)")
	flag.StringVar(&o.trustBundle, "trust-bundle", "/var/run/boxe-id/ca.pem", "component identity trust bundle (clusterTrustBundle projection)")
	flag.StringVar(&o.sandboxBundle, "sandbox-trust-bundle", "/var/run/boxe-id/sandbox-ca.pem", "Sandbox identity trust bundle, to check issued Sandbox Certificates")
	flag.StringVar(&o.instance, "instance", getenv("POD_NAME"), "this pod's name, for decision events (default $POD_NAME)")
	flag.StringVar(&o.dnsUpstreams, "dns-upstreams", "", "comma-separated IPv4[:PORT] resolvers the DNS relay forwards covered names to (default: the nameservers of -dns-resolv-conf)")
	flag.StringVar(&o.dnsResolvConf, "dns-resolv-conf", "/etc/resolv.conf", "resolv.conf to take the DNS relay's upstreams from when -dns-upstreams is empty")
	flag.DurationVar(&o.dnsTimeout, "dns-upstream-timeout", 2*time.Second, "timeout of each upstream DNS attempt")
	flag.StringVar(&o.metricsListen, "metrics-listen", ":9465", "plain HTTP /metrics listen address, in the node's network namespace (empty: none)")
	flag.Float64Var(&o.eventRate, "event-rate", 100, "decision events per second each Sandbox may write before they are suppressed into summaries (0: no limit)")
	flag.IntVar(&o.eventBurst, "event-burst", 1000, "decision events a Sandbox may write at once")
	flag.DurationVar(&o.eventSummaryEvery, "event-summary-interval", 10*time.Second, "how often suppressed events are summarised")
	flag.StringVar(&o.deliveryListen, "ingress-delivery-listen", defaultDeliveryListen(getenv("HOST_IP")),
		"IPv4:PORT the ingress delivery listener binds, outside the listener port range (default $HOST_IP:9444, or :9444; empty: no ingress delivery)")
	flag.StringVar(&o.ingressGatewayID, "ingress-gateway-id", "", "SPIFFE ID the only accepted ingress delivery client must carry (default spiffe://<trust-domain>/ns/<install-namespace>/sa/boxe-ingress)")
	// The DNS relay compiles policies as the Egress Gateway does, so
	// it answers an ingress hostname exactly when a sandboxToken rule
	// covers it.
	flag.StringVar(&o.ingressDomain, "ingress-domain", policy.DefaultIngressDomain, "the install's ingress domain, reserved for sandboxToken rules (equal to boxe-egress's)")
	flag.StringVar(&o.ingressAudience, "ingress-audience", policy.DefaultIngressAudience, "the only audience a sandboxToken rule may name (equal to boxe-egress's)")
	flag.StringVar(&o.runtimeClasses, "sandbox-runtime-classes", "", "the install's sandboxRuntimeClasses (comma-separated, required): a Sandbox pod under any other RuntimeClass is not registered, so the standing drop applies")
	flag.DurationVar(&o.staleAfter, "stale-after", freshness.StaleAfter, "the node's view of the API is stale once a watch or the heartbeat has not been proven for this long: DNS answers SERVFAIL and delivery refuses (shorter only on test clusters)")
	flag.DurationVar(&o.heartbeatEvery, "heartbeat-interval", freshness.HeartbeatEvery, "how often the node's own Node object is read to prove the API reachable")
	flag.DurationVar(&o.heartbeatTimeout, "heartbeat-timeout", freshness.HeartbeatTimeout, "deadline of each heartbeat read")
	flag.DurationVar(&o.narrowingWindow, "narrowing-window", nodeagent.NarrowingWindow, "after a policy narrows, tunnels opened this long after it are reset too; must exceed how long a gateway can admit on a stale view (its API client's HTTP/2 read idle plus ping timeout, plus delivery)")
	flag.DurationVar(&o.netpolCheck, "networkpolicy-check", 10*time.Second, "how often NetworkPolicies are checked against the Sandbox pods on this node whose interfaces have tc or TCX programs behind boxe's head program, besides on each NetworkPolicy change")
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

func defaultDeliveryListen(hostIP string) string {
	if hostIP == "" {
		return ":9444"
	}
	return hostIP + ":9444"
}
