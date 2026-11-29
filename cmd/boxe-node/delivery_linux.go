//go:build linux

package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sync"

	"github.com/prometheus/client_golang/prometheus"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	corelisters "k8s.io/client-go/listers/core/v1"
	"k8s.io/client-go/tools/cache"

	"github.com/samueltorres/boxe/internal/decisionlog"
	"github.com/samueltorres/boxe/internal/delivery"
	"github.com/samueltorres/boxe/internal/nodeagent"
	"github.com/samueltorres/boxe/internal/spiffeid"
	"github.com/samueltorres/boxe/internal/tlsconfig"
)

// noDelivery stands in for ingress delivery when it is disabled.
type noDelivery struct{}

func (noDelivery) Add(nodeagent.Registration)    {}
func (noDelivery) Remove(nodeagent.Registration) {}

// startDelivery opens the ingress delivery listener (P4.3) and returns it as
// a registration consumer. Until boxe-node's component certificate is loaded
// every handshake fails. An empty -ingress-delivery-listen disables it: no
// listener, so nothing reaches a Sandbox port.
func startDelivery(ctx context.Context, o options, pr nodeagent.PortRange, ic *identityClient, src delivery.Source,
	reg *prometheus.Registry, metrics *decisionlog.Metrics, log *slog.Logger) (nodeagent.Listeners, error) {
	if o.deliveryListen == "" {
		log.Warn("ingress delivery disabled (-ingress-delivery-listen empty)")
		return noDelivery{}, nil
	}
	ap, err := netip.ParseAddrPort(o.deliveryListen)
	if err != nil {
		// ":9444" and friends: any address.
		host, port, serr := net.SplitHostPort(o.deliveryListen)
		if serr != nil || host != "" {
			return nil, fmt.Errorf("-ingress-delivery-listen %q: want IPv4:PORT or :PORT", o.deliveryListen)
		}
		if ap, err = netip.ParseAddrPort("0.0.0.0:" + port); err != nil {
			return nil, fmt.Errorf("-ingress-delivery-listen %q: %w", o.deliveryListen, err)
		}
	}
	if !ap.Addr().Is4() || ap.Port() == 0 {
		return nil, fmt.Errorf("-ingress-delivery-listen %q: want an IPv4 address and a port", o.deliveryListen)
	}
	// The input chain drops every new connection to the listener range that
	// is not a Sandbox's redirect: a delivery port there would be unreachable.
	if ap.Port() >= pr.Min && ap.Port() <= pr.Max {
		return nil, fmt.Errorf("-ingress-delivery-listen port %d is inside the listener range %d-%d", ap.Port(), pr.Min, pr.Max)
	}
	ingressID, err := spiffeid.Component(o.trustDomain, o.installNamespace, "boxe-ingress")
	if err != nil {
		return nil, err
	}
	if o.ingressGatewayID != "" {
		if ingressID, err = spiffeid.Parse(o.ingressGatewayID); err != nil {
			return nil, fmt.Errorf("-ingress-gateway-id: %w", err)
		}
		log.Warn("ingress gateway identity overridden", "ingressGatewayID", ingressID.String())
	}
	failures := prometheus.NewCounter(prometheus.CounterOpts{
		Name: "boxe_ingress_delivery_handshake_failures_total",
		Help: "TLS handshakes on the ingress delivery listener that failed (wrong or no client certificate, wrong ALPN, timeout).",
	})
	open := prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "boxe_ingress_delivery_open_streams",
		Help: "Delivered ingress streams open now. The node has no idle limit of its own; the Ingress Gateway's stream idle timeout bounds them (D27).",
	})
	reg.MustRegister(failures, open)
	events := &delivery.Events{W: os.Stdout, Instance: o.instance, Metrics: metrics}
	if o.eventRate > 0 {
		events.Limiter = &decisionlog.Limiter{Rate: o.eventRate, Burst: o.eventBurst, MaxKeys: 4096}
	}
	go events.Run(ctx, o.eventSummaryEvery)

	d := delivery.New(delivery.Config{
		NodeName: o.nodeName, TrustDomain: o.trustDomain,
		ServerTLS: ic.serverTLS(tlsconfig.AuthorizeIDs(ingressID)),
		Source:    src, Events: events, Log: log.With("component", "ingress-delivery"),
		HandshakeFailed: failures.Inc, OpenStreams: open,
	})
	ln, err := net.Listen("tcp4", ap.String())
	if err != nil {
		return nil, fmt.Errorf("ingress delivery listener: %w", err)
	}
	go func() {
		if err := d.Serve(ctx, ln); err != nil {
			log.Error("ingress delivery listener failed; no ingress until restart", "err", err)
		}
	}()
	go func() { <-ctx.Done(); d.Close() }()
	log.Info("ingress delivery listening", "addr", ap.String(), "ingressGatewayID", ingressID.String())
	return d, nil
}

// serverTLS returns the delivery listener's TLS configuration over this
// pod's component certificate, or nil until it is loaded.
func (c *identityClient) serverTLS(authorize tlsconfig.Authorizer) func() *tls.Config {
	var (
		once sync.Once
		cfg  *tls.Config
	)
	return func() *tls.Config {
		c.mu.Lock()
		src := c.src
		c.mu.Unlock()
		if src == nil {
			return nil
		}
		once.Do(func() { cfg = src.ServerConfig(authorize) })
		return cfg
	}
}

// deliverySource is the informer caches as delivery.Source.
type deliverySource struct {
	*delivery.WatchHealth
	pods      corelisters.PodLister
	sandboxes cache.GenericLister
}

func (s *deliverySource) Pod(namespace, name string) *corev1.Pod {
	p, err := s.pods.Pods(namespace).Get(name)
	if err != nil {
		return nil
	}
	return p
}

func (s *deliverySource) Sandbox(namespace, name string) *metav1.ObjectMeta {
	return (&informerSource{sandboxes: s.sandboxes}).Sandbox(namespace, name)
}
