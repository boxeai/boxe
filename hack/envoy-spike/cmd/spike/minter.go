package main

import (
	"crypto/x509"
	"flag"
	"fmt"
	"log"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"crypto/ecdsa"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	discovery "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	secretservice "github.com/envoyproxy/go-control-plane/envoy/service/secret/v3"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"
)

const secretTypeURL = "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret"

type minter struct {
	secretservice.UnimplementedSecretDiscoveryServiceServer
	ca    *keyPair
	nonce atomic.Int64
}

func runMinter(args []string) {
	fs := flag.NewFlagSet("minter", flag.ExitOnError)
	addr := fs.String("addr", ":50052", "listen address")
	dir := fs.String("pki", "run", "PKI directory")
	_ = fs.Parse(args)
	pair := loadPair(*dir, "mitm-ca")
	caCert, _ := x509.ParseCertificate(pair.Certificate[0])
	m := &minter{ca: &keyPair{cert: caCert, der: pair.Certificate[0], key: pair.PrivateKey.(*ecdsa.PrivateKey)}}
	ln, err := net.Listen("tcp", *addr)
	must(err)
	s := grpc.NewServer()
	secretservice.RegisterSecretDiscoveryServiceServer(s, m)
	log.Printf("minter listening on %s", *addr)
	must(s.Serve(ln))
}

// DeltaSecrets answers Envoy's on-demand secret subscriptions: every subscribed
// name is a server name the tunnelled client sent; mint a leaf for it.
func (m *minter) DeltaSecrets(stream secretservice.SecretDiscoveryService_DeltaSecretsServer) error {
	for {
		req, err := stream.Recv()
		if err != nil {
			return err
		}
		if req.GetErrorDetail() != nil {
			log.Printf("NACK: %s", req.GetErrorDetail().GetMessage())
			continue
		}
		var resources []*discovery.Resource
		var removed []string
		for _, name := range req.GetResourceNamesSubscribe() {
			if !strings.HasSuffix(name, ".test") {
				log.Printf("MINT refused name=%q", name)
				removed = append(removed, name)
				continue
			}
			leaf := m.ca.leaf(name, []string{name}, nil, 15*time.Minute)
			chain := append(leaf.certPEM(), m.ca.certPEM()...)
			secret := &tlsv3.Secret{Name: name, Type: &tlsv3.Secret_TlsCertificate{TlsCertificate: &tlsv3.TlsCertificate{
				CertificateChain: &corev3.DataSource{Specifier: &corev3.DataSource_InlineBytes{InlineBytes: chain}},
				PrivateKey:       &corev3.DataSource{Specifier: &corev3.DataSource_InlineBytes{InlineBytes: leaf.keyPEM()}},
			}}}
			body, err := anypb.New(secret)
			if err != nil {
				return err
			}
			resources = append(resources, &discovery.Resource{
				Name: name, Version: leaf.cert.SerialNumber.String(), Resource: body,
				Ttl: durationpb.New(14 * time.Minute),
			})
			log.Printf("MINT name=%q serial=%s notAfter=%s", name, leaf.cert.SerialNumber.Text(16)[:8], leaf.cert.NotAfter.Format(time.RFC3339))
		}
		if len(resources) == 0 && len(removed) == 0 {
			continue
		}
		if err := stream.Send(&discovery.DeltaDiscoveryResponse{
			TypeUrl: secretTypeURL, Resources: resources, RemovedResources: removed,
			Nonce: fmt.Sprint(m.nonce.Add(1)),
		}); err != nil {
			return err
		}
	}
}
