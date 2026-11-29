//go:build linux

package main

import (
	"context"
	"crypto/x509"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"

	identityv1 "github.com/samueltorres/boxe/api/proto/boxe/identity/v1"
	"github.com/samueltorres/boxe/internal/certrecord"
	"github.com/samueltorres/boxe/internal/spiffeid"
	"github.com/samueltorres/boxe/internal/tlsconfig"
	"github.com/samueltorres/boxe/internal/tunnel"
)

// startTunnel returns the Tunnel. Its identity service client and trust
// bundles are loaded in the background: until they are, every certificate
// request fails as UNAVAILABLE and is retried, so every Tunnel listener
// resets its connections (fail closed) while confinement runs regardless.
func startTunnel(ctx context.Context, o options, cs kubernetes.Interface, log *slog.Logger) (*tunnel.Tunnel, *identityClient, error) {
	identityID, err := spiffeid.Component(o.trustDomain, o.installNamespace, "boxe-identity")
	if err != nil {
		return nil, nil, err
	}
	gatewayID, err := spiffeid.Component(o.trustDomain, o.installNamespace, "boxe-egress")
	if err != nil {
		return nil, nil, err
	}
	if o.egressGatewayID != "" {
		if gatewayID, err = spiffeid.Parse(o.egressGatewayID); err != nil {
			return nil, nil, fmt.Errorf("-egress-gateway-id: %w", err)
		}
		log.Warn("egress gateway identity overridden", "gatewayID", gatewayID.String())
	}
	ic := &identityClient{}
	go ic.load(ctx, o, identityID, log)
	log.Info("tunnel configured", "gateway", o.egressGateway, "gatewayID", gatewayID.String(),
		"identityService", o.identityService)
	return tunnel.New(tunnel.Config{
		TrustDomain:  o.trustDomain,
		Gateway:      o.egressGateway,
		GatewayID:    gatewayID,
		GatewayRoots: ic.componentRoots,
		SandboxRoots: ic.sandboxRoots,
		Issuer:       ic,
		Log:          log.With("component", "tunnel"),
		OnIssued:     recordIssued(ctx, cs, log.With("component", "certrecord")),
	}), ic, nil
}

// recordIssued returns the Tunnel's OnIssued hook: it writes the
// certificate record (internal/certrecord) for boxectl from one goroutine,
// dropping records when the API server falls behind rather than delaying a
// Tunnel. The record is a report; nothing enforces on it.
func recordIssued(ctx context.Context, cs kubernetes.Interface, log *slog.Logger) func(tunnel.Issued) {
	queue := make(chan certrecord.Issued, 256)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case r := <-queue:
				wctx, cancel := context.WithTimeout(ctx, 10*time.Second)
				if err := certrecord.Write(wctx, cs, r, time.Now()); err != nil {
					log.Warn("certificate record not written", "pod", r.Namespace+"/"+r.PodName, "serial", r.Serial, "err", err)
				}
				cancel()
			}
		}
	}()
	return func(i tunnel.Issued) {
		r := certrecord.Issued{Namespace: i.Namespace, PodName: i.PodName, PodUID: types.UID(i.PodUID),
			NodeName: i.NodeName, SPIFFEID: i.SPIFFEID, Serial: i.Serial, NotAfter: i.NotAfter}
		select {
		case queue <- r:
		default:
			log.Warn("certificate record dropped: queue full", "pod", i.Namespace+"/"+i.PodName, "serial", i.Serial)
		}
	}
}

// identityClient is the identity service client over boxe-node's own
// component certificate, and the trust bundles mounted beside it.
type identityClient struct {
	mu     sync.Mutex
	client identityv1.IdentityServiceClient
	src    *tlsconfig.Source
	sbx    *tlsconfig.Bundle
}

func (c *identityClient) load(ctx context.Context, o options, identityID spiffeid.ID, log *slog.Logger) {
	for {
		src, err := tlsconfig.NewSource(o.credentialBundle, o.trustBundle, tlsconfig.WithOnRotate(func(leaf *x509.Certificate) {
			id, _ := spiffeid.FromCertificate(leaf)
			log.Info("component certificate loaded", "id", id.String(), "serial", leaf.SerialNumber.Text(16),
				"notAfter", leaf.NotAfter.UTC().Format(time.RFC3339))
		}))
		var sbx *tlsconfig.Bundle
		if err == nil {
			sbx, err = tlsconfig.NewBundle(o.sandboxBundle, tlsconfig.DefaultRefreshInterval)
		}
		var conn *grpc.ClientConn
		if err == nil {
			conn, err = grpc.NewClient(o.identityService,
				grpc.WithTransportCredentials(credentials.NewTLS(src.ClientConfig(tlsconfig.AuthorizeIDs(identityID)))))
		}
		if err == nil {
			c.mu.Lock()
			c.client, c.src, c.sbx = identityv1.NewIdentityServiceClient(conn), src, sbx
			c.mu.Unlock()
			go func() { <-ctx.Done(); _ = conn.Close() }()
			return
		}
		log.Error("tunnel credentials not loaded; Sandbox tunnels reset every connection until they are", "err", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

// MintSandboxCertificate implements tunnel.Issuer.
func (c *identityClient) MintSandboxCertificate(ctx context.Context, in *identityv1.MintSandboxCertificateRequest, opts ...grpc.CallOption) (*identityv1.MintSandboxCertificateResponse, error) {
	c.mu.Lock()
	cl := c.client
	c.mu.Unlock()
	if cl == nil {
		return nil, status.Error(codes.Unavailable, "boxe-node's component certificate is not loaded")
	}
	return cl.MintSandboxCertificate(ctx, in, opts...)
}

func (c *identityClient) componentRoots() *x509.CertPool {
	c.mu.Lock()
	src := c.src
	c.mu.Unlock()
	if src == nil {
		return nil
	}
	return src.Roots()
}

func (c *identityClient) sandboxRoots() *x509.CertPool {
	c.mu.Lock()
	sbx := c.sbx
	c.mu.Unlock()
	if sbx == nil {
		return nil
	}
	return sbx.Roots()
}
